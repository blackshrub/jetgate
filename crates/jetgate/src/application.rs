//! The applications behind the server, and the connections to them.
use crate::{net::Address, runtime::here, socket::Socket};
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    io,
    task::Poll,
    time::Duration,
};

const CONNECT_TIME: Duration = Duration::from_secs(5);

pub struct Application {
    address: Address,
    /// Connections that wait for a request.
    idle: RefCell<Vec<Socket>>,
    /// The task that removes those which the application has closed.
    sweeper: Cell<Option<u32>>,
}

impl Application {
    pub fn new(address: Address) -> Self {
        Self { address, idle: RefCell::default(), sweeper: Cell::new(None) }
    }

    /// A connection that is still open, and that has carried requests before.
    pub fn used(&self) -> Option<Socket> {
        let mut idle = self.idle.borrow_mut();
        std::iter::from_fn(|| idle.pop()).find(|socket| !socket.is_disturbed())
    }

    pub async fn connect(&self) -> io::Result<Socket> {
        here().limit(CONNECT_TIME);
        Socket::connect(&self.address).await
    }

    /// Keeps a connection for the next request.
    pub fn keep(&self, socket: Socket) {
        // Shows at once if the application closes it.
        socket.receive_later();
        if let Some(sweeper) = self.sweeper.get() {
            socket.call(sweeper);
        }
        self.idle.borrow_mut().push(socket);
    }

    /// Removes the connections that the application closes.
    pub async fn sweep(&self) {
        self.sweeper.set(Some(here().current()));
        poll_fn::<(), _>(|_| {
            self.idle.borrow_mut().retain(|socket| !socket.is_disturbed());
            Poll::Pending
        })
        .await;
    }
}
