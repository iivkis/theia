//! Gate B candidate only. Fixed documentation-prefix endpoints, no carrier,
//! routes, DNS, policy or product activation. Single-threaded C ABI harness.
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant,
    wire::{HardwareAddress, IpAddress, IpCidr},
};
use std::collections::VecDeque;

const MTU: usize = 1500;
const QUEUE: usize = 32;
const TCP_BYTES: usize = 16 * 1024;
const UDP_BYTES: usize = 8 * MTU;
const PORT: u16 = 49002;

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
    link: Link,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: SocketHandle,
    udp: SocketHandle,
    family: u32,
    last_ms: i64,
    saw_tcp_data: bool,
}
impl Lab {
    fn new(family: u32, seed: u64) -> Option<Self> {
        let (addr, prefix) = match family {
            4 => (IpAddress::v4(192, 0, 2, 2), 30),
            6 => (IpAddress::v6(0x2001, 0xdb8, 0x7468, 0x6569, 0, 0, 0, 2), 126),
            _ => return None,
        };
        let mut link = Link::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut link, Instant::from_millis(0));
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(addr, prefix)).unwrap());
        let mut sockets = SocketSet::new(Vec::new());
        let mut stream = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
            tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
        );
        stream.listen(PORT).ok()?;
        let tcp = sockets.add(stream);
        let mut datagrams = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; UDP_BYTES]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; UDP_BYTES]),
        );
        datagrams.bind(PORT).ok()?;
        let udp = sockets.add(datagrams);
        Some(Self { link, iface, sockets, tcp, udp, family, last_ms: 0, saw_tcp_data: false })
    }

    fn accepts(&self, frame: &[u8]) -> bool {
        // No real targets or unspecified/other host addresses. This fixture
        // intentionally accepts only base headers; fragmentation is not proved.
        match self.family {
            4 => frame.len() >= 20 && frame[0] == 0x45
                && usize::from(u16::from_be_bytes([frame[2], frame[3]])) == frame.len()
                && (u16::from_be_bytes([frame[6], frame[7]]) & 0x3fff) == 0
                && frame[12..20] == [192, 0, 2, 1, 192, 0, 2, 2]
                && matches!(frame[9], 6 | 17),
            6 => frame.len() >= 40 && frame[0] >> 4 == 6
                && usize::from(u16::from_be_bytes([frame[4], frame[5]])) + 40 == frame.len()
                && frame[8..24] == [0x20,1,0x0d,0xb8,0x74,0x68,0x65,0x69,0,0,0,0,0,0,0,1]
                && frame[24..40] == [0x20,1,0x0d,0xb8,0x74,0x68,0x65,0x69,0,0,0,0,0,0,0,2]
                && matches!(frame[6], 6 | 17),
            _ => false,
        }
    }

    fn poll(&mut self, ms: i64) -> bool {
        if ms < self.last_ms || self.link.fault { return false; }
        self.last_ms = ms;
        let now = Instant::from_millis(ms);
        let _ = self.iface.poll(now, &mut self.link, &mut self.sockets);
        let stream = self.sockets.get_mut::<tcp::Socket>(self.tcp);
        // Read only what the transmit queue can retain. No acked payload is
        // removed from application storage without a place for its echo.
        if stream.can_recv() && stream.can_send() {
            let count = stream.recv_queue().min(stream.send_capacity() - stream.send_queue()).min(MTU);
            if count > 0 {
                let mut buf = [0; MTU];
                let Ok(n) = stream.recv_slice(&mut buf[..count]) else { return false; };
                if stream.send_slice(&buf[..n]).ok() != Some(n) { return false; }
                self.saw_tcp_data |= n != 0;
            }
        }
        if self.saw_tcp_data && !stream.may_recv() && stream.may_send() {
            stream.close(); // FIN after queued echo; peer's half-close is independent.
        }
        let dgram = self.sockets.get_mut::<udp::Socket>(self.udp);
        if dgram.can_recv() && dgram.can_send() {
            // Fixed fixture: at most MTU per input; one reply per accepted datagram.
            let mut buf = [0; MTU];
            let Ok((n, meta)) = dgram.recv_slice(&mut buf) else { return false; };
            if dgram.send_slice(&buf[..n], meta.endpoint).is_err() { return false; }
        }
        let _ = self.iface.poll(now, &mut self.link, &mut self.sockets);
        !self.link.fault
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
    if lab.link.push(frame) { 1 } else { -1 }
}
#[no_mangle]
pub unsafe extern "C" fn theia_lab_poll(lab: *mut Lab, ms: i64) -> i32 {
    let Some(lab) = lab.as_mut() else { return -1; };
    if lab.poll(ms) { 1 } else { -1 }
}
#[no_mangle]
pub unsafe extern "C" fn theia_lab_output(lab: *mut Lab, out: *mut u8, cap: usize) -> i32 {
    let Some(lab) = lab.as_mut() else { return -1; };
    let Some(frame) = lab.link.tx.front() else { return 0; };
    if out.is_null() || cap < frame.len() { return -1; }
    std::ptr::copy_nonoverlapping(frame.as_ptr(), out, frame.len());
    let len = frame.len() as i32;
    lab.link.tx.pop_front();
    len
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
