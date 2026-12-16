//! Scoped listener ownership and bounded generation draining.
//! Actual transport binding, admission and identity preparation remain with
//! their product owners. No detached listener tasks.
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use theia_transport::error::ServerError;
use tokio::{
    sync::watch,
    task::{JoinError, JoinSet},
    time::timeout,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationPhase {
    Prepared,
    Active,
    Drain,
}

pub const GENERATION_DRAIN: Duration = Duration::from_secs(20);

pub async fn await_generation_activation(phase: &mut watch::Receiver<GenerationPhase>) -> bool {
    loop {
        let current = *phase.borrow_and_update();
        match current {
            GenerationPhase::Active => return true,
            GenerationPhase::Drain => return false,
            GenerationPhase::Prepared => {}
        }
        if phase.changed().await.is_err() {
            return false;
        }
    }
}

/// A closed controller is also a drain request. A receiver cloned after
/// publication must observe Drain even if no further notification arrives.
pub fn generation_draining(phase: &watch::Receiver<GenerationPhase>) -> bool {
    *phase.borrow() == GenerationPhase::Drain || phase.has_changed().is_err()
}

pub async fn await_generation_drain(phase: &mut watch::Receiver<GenerationPhase>) {
    while !generation_draining(phase) {
        if phase.changed().await.is_err() {
            break;
        }
    }
}

pub const GROUP_DRAIN: Duration = Duration::from_secs(GENERATION_DRAIN.as_secs() + 2);

#[derive(Default)]
pub struct ListenerTasks {
    tasks: JoinSet<(String, Result<(), ServerError>)>,
    phases: HashMap<String, watch::Sender<GenerationPhase>>,
    draining: HashSet<String>,
}

impl ListenerTasks {
    pub fn spawn(
        &mut self,
        id: String,
        sender: watch::Sender<GenerationPhase>,
        mut tasks: JoinSet<Result<(), ServerError>>,
    ) {
        let receiver = sender.subscribe();
        self.phases.insert(id.clone(), sender);
        // Own every transport task for this inbound in a scoped group.
        // Dropping the parent cancels the entire group, including on
        // panic. An active group exiting unexpectedly is fatal.
        self.tasks.spawn(async move {
            let mut phase = receiver;
            let result = loop {
                if *phase.borrow() == GenerationPhase::Drain {
                    break Ok(());
                }
                tokio::select! {
                    change=phase.changed()=>{
                        if change.is_err(){break Ok(());}
                    }
                    joined=tasks.join_next()=>{
                        if *phase.borrow()==GenerationPhase::Drain{break Ok(());}
                        break match joined{Some(Ok(Err(e)))=>Err(e),_=>Err(ServerError::Io)};
                    }
                }
            };
            if result.is_ok() {
                let _ = timeout(GROUP_DRAIN, async {
                    while tasks.join_next().await.is_some() {}
                })
                .await;
            }
            tasks.shutdown().await;
            (id, result)
        });
    }

    pub fn is_healthy_before_activation(&mut self) -> bool {
        self.tasks.try_join_next().is_none()
    }

    pub fn start(&self) {
        for phase in self.phases.values() {
            phase.send_replace(GenerationPhase::Active);
        }
    }

    pub fn drain(&self) {
        for phase in self.phases.values() {
            phase.send_replace(GenerationPhase::Drain);
        }
    }

    pub fn remove_inbounds(&mut self, removed: &HashSet<String>) {
        for id in removed {
            if let Some(phase) = self.phases.get(id) {
                self.draining.insert(id.clone());
                phase.send_replace(GenerationPhase::Drain);
            }
        }
    }

    pub fn has_draining(&self) -> bool {
        !self.draining.is_empty()
    }

    pub fn finish_draining(&mut self, id: &str) -> bool {
        if !self.draining.remove(id) {
            return false;
        }
        self.phases.remove(id);
        true
    }

    pub fn inbound_count(&self) -> usize {
        self.phases.len()
    }

    pub async fn join_next(
        &mut self,
    ) -> Option<Result<(String, Result<(), ServerError>), JoinError>> {
        self.tasks.join_next().await
    }

    pub async fn shutdown(&mut self) {
        self.tasks.shutdown().await;
    }

    pub fn abort_all(&mut self) {
        self.tasks.abort_all();
    }

    pub async fn wait_drained(&mut self) {
        let _ = timeout(GROUP_DRAIN, async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tokio::sync::oneshot;

    fn add(groups: &mut ListenerTasks, id: &str, phase: GenerationPhase) -> oneshot::Receiver<()> {
        let (owner, mut receiver) = watch::channel(phase);
        let (ready, signal) = oneshot::channel();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            if await_generation_activation(&mut receiver).await {
                let _ = ready.send(());
                await_generation_drain(&mut receiver).await;
            }
            Ok(())
        });
        groups.spawn(id.to_owned(), owner, tasks);
        signal
    }

    #[tokio::test]
    async fn prepared_activation_and_partial_drain_leave_retained_group_running() {
        let mut groups = ListenerTasks::default();
        let mut first = add(&mut groups, "first", GenerationPhase::Prepared);
        let mut second = add(&mut groups, "second", GenerationPhase::Prepared);
        tokio::task::yield_now().await;
        assert!(first.try_recv().is_err());
        assert!(second.try_recv().is_err());
        assert!(groups.is_healthy_before_activation());
        groups.start();
        first.await.unwrap();
        second.await.unwrap();
        groups.remove_inbounds(&HashSet::from(["first".to_owned()]));
        assert!(groups.has_draining());
        let (id, result) = groups.join_next().await.unwrap().unwrap();
        assert_eq!(id, "first");
        assert_eq!(result, Ok(()));
        assert!(groups.finish_draining(&id));
        assert!(!groups.has_draining());
        assert_eq!(groups.inbound_count(), 1);
        assert!(groups.is_healthy_before_activation());
        groups.drain();
        let (id, result) = groups.join_next().await.unwrap().unwrap();
        assert_eq!(id, "second");
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn active_group_unexpected_exit_is_fatal() {
        let mut groups = ListenerTasks::default();
        let (owner, _) = watch::channel(GenerationPhase::Active);
        let mut tasks = JoinSet::new();
        tasks.spawn(async { Ok(()) });
        groups.spawn("unexpected".into(), owner, tasks);
        let (id, result) = groups.join_next().await.unwrap().unwrap();
        assert_eq!(id, "unexpected");
        assert_eq!(result, Err(ServerError::Io));
    }

    #[tokio::test(start_paused = true)]
    async fn unresponsive_transport_is_aborted_after_bounded_drain() {
        struct Resource(Arc<AtomicBool>);
        impl Drop for Resource {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let mut groups = ListenerTasks::default();
        let (owner, _) = watch::channel(GenerationPhase::Active);
        let released = Arc::new(AtomicBool::new(false));
        let resource = Resource(released.clone());
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _resource = resource;
            std::future::pending::<Result<(), ServerError>>().await
        });
        groups.spawn("blocked".into(), owner, tasks);
        groups.drain();
        let (_, result) = groups.join_next().await.unwrap().unwrap();
        assert_eq!(result, Ok(()));
        assert!(released.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn controller_loss_and_late_drain_receivers_fail_closed() {
        let (owner, mut receiver) = watch::channel(GenerationPhase::Prepared);
        owner.send_replace(GenerationPhase::Drain);
        assert!(!await_generation_activation(&mut receiver).await);
        let mut late = owner.subscribe();
        await_generation_drain(&mut late).await;
        assert!(generation_draining(&late));
        let (owner, mut receiver) = watch::channel(GenerationPhase::Prepared);
        drop(owner);
        assert!(!await_generation_activation(&mut receiver).await);
        assert!(generation_draining(&receiver));
    }
}
