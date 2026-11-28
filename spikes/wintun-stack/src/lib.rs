//! Gate B candidate only. Fixed documentation-prefix endpoints, no carrier,
//! routes, DNS, policy or product activation. Single-threaded C ABI harness.
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant,
};
use std::collections::VecDeque;

pub mod flow_stack;
use flow_stack::{Error as StackError, FlowStack, Ingress, OutputTicket, Read};

const MTU: usize = 1500;
const QUEUE: usize = 32;
const TCP_BYTES: usize = 16 * 1024;
const UDP_BYTES: usize = 8 * MTU;

#[derive(Default)]
struct Link {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    fault: bool,
}
impl Link {
    fn push(&mut self, data: &[u8]) -> bool {
        if data.is_empty() || data.len() > MTU || self.rx.len() >= QUEUE {
            return false;
        }
        self.rx.push_back(data.to_vec());
        true
    }
}
struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
struct Tx<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    fault: &'a mut bool,
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // smoltcp is required to honor the announced MTU. Treat a violation
        // as a fatal fixture error rather than emitting a superpacket.
        assert!(len <= MTU, "candidate exceeded L3 MTU");
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        if self.queue.len() < QUEUE {
            self.queue.push_back(frame);
        } else {
            *self.fault = true;
        }
        result
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= QUEUE {
            return None;
        }
        let rx = self.rx.pop_front()?;
        Some((Rx(rx), Tx { queue: &mut self.tx, fault: &mut self.fault }))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.tx.len() < QUEUE).then_some(Tx {
            queue: &mut self.tx,
            fault: &mut self.fault,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(QUEUE);
        caps
    }
}

pub struct Lab {
    stack: FlowStack,
    family: u32,
    output: Option<OutputTicket>,
}
impl Lab {
    fn new(family: u32, seed: u64) -> Option<Self> {
        let (v4, v6) = match family {
            4 => (Some("192.0.2.1".parse().ok()?), None),
            6 => (None, Some("2001:db8:7468:6569::1".parse().ok()?)),
            _ => return None,
        };
        Some(Self { stack: FlowStack::new(v4, v6, seed).ok()?, family, output: None })
    }

    fn accepts(&self, frame: &[u8]) -> bool {
        // Native echo harness remains restricted to documentation prefixes.
        // The underlying FlowStack is not restricted to the echo endpoint.
        match self.family {
            4 => frame.len() >= 20 && frame[0] == 0x45
                && frame[12..20] == [192, 0, 2, 1, 192, 0, 2, 2]
                && matches!(frame[9], 6 | 17),
            6 => frame.len() >= 40 && frame[0] >> 4 == 6
                && frame[8..24] == [0x20,1,0x0d,0xb8,0x74,0x68,0x65,0x69,0,0,0,0,0,0,0,1]
                && frame[24..40] == [0x20,1,0x0d,0xb8,0x74,0x68,0x65,0x69,0,0,0,0,0,0,0,2]
                && matches!(frame[6], 6 | 17),
            _ => false,
        }
    }

    fn poll(&mut self, ms: i64) -> bool {
        if self.stack.poll(ms).is_err() { return false; }
        for id in self.stack.ids() {
            let cap = match self.stack.write_capacity(id) {
                Ok(n) => n.min(MTU),
                Err(StackError::Closed) => continue,
                Err(_) => return false,
            };
            // Do not consume TCP bytes or UDP datagrams without reserving
            // capacity for their exact echo.
            if cap == 0 { continue; }
            let mut buf = [0; MTU];
            match self.stack.read(id, &mut buf[..cap]) {
                Ok(Read::Data(n)) => {
                    if self.stack.write(id, &buf[..n]).ok() != Some(n) { return false; }
                }
                Ok(Read::Eof) => {
                    if self.stack.finish_tx(id).is_err() { return false; }
                }
                Ok(Read::Pending) | Err(StackError::Closed) => {}
                Err(_) => return false,
            }
        }
        self.stack.poll(ms).is_ok()
    }
}

// Safety: all handles are exclusively owned by the C++ fixture thread;
// buffers are valid for the specified sizes and never alias the Lab.
#[no_mangle]
pub extern "C" fn theia_lab_new(family: u32, seed: u64) -> *mut Lab {
    Lab::new(family, seed).map_or(std::ptr::null_mut(), |lab| Box::into_raw(Box::new(lab)))
}
#[no_mangle]
pub unsafe extern "C" fn theia_lab_free(lab: *mut Lab) {
    if !lab.is_null() { drop(Box::from_raw(lab)); }
}
#[no_mangle]
pub unsafe extern "C" fn theia_lab_input(lab: *mut Lab, data: *const u8, len: usize) -> i32 {
    let Some(lab) = lab.as_mut() else { return -1; };
    if data.is_null() || len == 0 || len > MTU { return -1; }
    let frame = std::slice::from_raw_parts(data, len);
    if !lab.accepts(frame) { return 0; } // unrelated adapter control traffic
    match lab.stack.ingest(frame, true) {
        Ok(Ingress::New(id, _)) => if lab.stack.admit(id).is_ok() { 1 } else { -1 },
        Ok(Ingress::Existing(_)) => 1,
        // A bounded queue can drop a frame; TCP will retransmit. No original
        // or duplicate datagram is emitted on resource pressure.
        Err(StackError::Backpressure | StackError::Capacity | StackError::Closed) => 0,
        Err(_) => -1,
    }
}
#[no_mangle]
pub unsafe extern "C" fn theia_lab_poll(lab: *mut Lab, ms: i64) -> i32 {
    let Some(lab) = lab.as_mut() else { return -1; };
    if lab.poll(ms) { 1 } else { -1 }
}
#[no_mangle]
pub unsafe extern "C" fn theia_lab_output(lab: *mut Lab, out: *mut u8, cap: usize) -> i32 {
    let Some(lab) = lab.as_mut() else { return -1; };
    let Ok(result) = lab.stack.peek_output() else { return -1; };
    let Some((meta, frame)) = result else { return 0; };
    if out.is_null() || cap < frame.len() { return -1; }
    std::ptr::copy_nonoverlapping(frame.as_ptr(), out, frame.len());
    let len = frame.len() as i32;
    lab.output = Some(meta.ticket);
    len
}

/// Confirm only after the actual Wintun SendPacket call. Allocation
/// exhaustion leaves the exact pending packet available for the next poll.
#[no_mangle]
pub unsafe extern "C" fn theia_lab_output_commit(lab: *mut Lab) -> i32 {
    let Some(lab) = lab.as_mut() else { return -1; };
    let Some(ticket) = lab.output.take() else { return -1; };
    if lab.stack.commit_output(ticket).is_ok() { 1 } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_queues_and_backpressure() {
        let mut link = Link::default();
        for _ in 0..QUEUE { assert!(link.push(&[0; MTU])); }
        assert!(!link.push(&[1]));
        assert!(!link.push(&[0; MTU + 1]));
        assert_eq!(link.rx.len(), QUEUE);
        for _ in 0..QUEUE {
            link.transmit(Instant::from_millis(0)).unwrap().consume(1, |b| b[0] = 9);
        }
        assert!(link.transmit(Instant::from_millis(0)).is_none());
        assert!(link.receive(Instant::from_millis(0)).is_none());
        assert_eq!(link.rx.len(), QUEUE);
        link.tx.pop_front();
        assert!(link.receive(Instant::from_millis(0)).is_some());
        assert_eq!(link.rx.len(), QUEUE - 1);
    }
    #[test]
    fn fixture_scope_and_clock() {
        let mut lab = Lab::new(4, 1).unwrap();
        assert!(Lab::new(5, 1).is_none());
        assert!(!lab.accepts(&[0; 20]));
        assert!(lab.poll(10));
        assert!(!lab.poll(9));
    }
}
