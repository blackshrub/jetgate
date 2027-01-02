//! The threads that open files for visitors. They are somebody else from their first moment on, and only root can make them so. A server that
//! gives up being root therefore has all workers, and one thread more, take these rights first. What starts later is a child of that thread,
//! and the system gives a child the rights of the one that has made it.
use crate::{net, rights::Rights};
use std::{
    io,
    sync::{Arc, Mutex, OnceLock, PoisonError, mpsc},
    thread,
};

type Work = Box<dyn FnOnce() + Send>;
/// Whoever could not start a thread for it leaves it here for the next one.
type Held = Arc<Mutex<Option<Work>>>;

/// A thread that somebody wants, and where the answer goes.
struct Order {
    name: String,
    work: Held,
    made: mpsc::Sender<io::Result<()>>,
}

/// What to do if the system starts no thread.
pub const MORE_THREADS: &str = "If the service has a limit for threads or processes, allow more, for example with TasksMax=infinity and \
                                LimitNPROC=infinity";

/// Whose rights they are, and where it takes orders.
static CREW: OnceLock<(Rights, mpsc::Sender<Order>)> = OnceLock::new();

/// Has one thread stay that makes others with these rights. To be called while this one is still root.
pub fn stay(rights: &Rights) -> io::Result<()> {
    let (orders, all) = mpsc::channel::<Order>();
    let (is_taken, taken) = mpsc::channel();
    let own = rights.clone();
    let work = move || {
        let result = own.take();
        let is_fine = result.is_ok();
        let _ = is_taken.send(result);
        while is_fine && let Ok(Order { name, work, made }) = all.recv() {
            let _ = made.send(thread::Builder::new().name(name).spawn(move || begin(&work)).map(drop));
        }
    };
    thread::Builder::new().name("crew".to_owned()).stack_size(net::STACK).spawn(work)?;
    taken.recv().map_err(io::Error::other)??;
    let _ = CREW.set((rights.clone(), orders));
    Ok(())
}

/// Starts a thread with these rights, if there are any, and says if that does not work.
pub fn start(rights: Option<&Rights>, name: &str, work: impl FnOnce() + Send + 'static) -> io::Result<()> {
    let Some(rights) = rights else { return thread::Builder::new().name(name.to_owned()).spawn(work).map(drop) };
    let (made, heard) = mpsc::channel();
    let work: Held = Arc::new(Mutex::new(Some(Box::new(work))));
    if let Some((_, crew)) = CREW.get().filter(|(whose, _)| whose == rights) {
        let _ = crew.send(Order { name: name.to_owned(), work: work.clone(), made: made.clone() });
        drop(made);
        let why = match heard.recv() {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => e,
            Err(_) => io::Error::other("the thread that starts others has ended"),
        };
        // A limit for processes counts for the crew, and not for root. As long as this thread is root, it can do it itself.
        return alone(rights, name, work).map_err(|e| {
            let also = if e.raw_os_error() == why.raw_os_error() { String::new() } else { format!(", and as root: {e}") };
            io::Error::new(why.kind(), format!("{why}{also}"))
        });
    }
    alone(rights, name, work)
}

/// The same without the crew.
fn alone(rights: &Rights, name: &str, work: Held) -> io::Result<()> {
    let (made, heard) = mpsc::channel();
    let rights = rights.clone();
    let work = move || {
        let result = rights.take();
        let is_fine = result.is_ok();
        let _ = made.send(result);
        if is_fine {
            begin(&work);
        }
    };
    thread::Builder::new().name(name.to_owned()).spawn(work)?;
    heard.recv().map_err(io::Error::other)?
}

/// Does the work, unless it has been done already.
fn begin(work: &Held) {
    let work = work.lock().unwrap_or_else(PoisonError::into_inner).take();
    work.into_iter().for_each(|work| work());
}

/// Something that somebody waits for, and what comes out of it. Both stay with the one that waits.
struct Place<F, T> {
    what: Mutex<Option<F>>,
    result: Mutex<Option<T>>,
}

impl<T, F: FnOnce() -> T> Place<F, T> {
    /// # Safety
    /// A place of this kind has to be there until this is over.
    unsafe fn work(at: *const ()) {
        // SAFETY: as above.
        let place = unsafe { &*at.cast::<Self>() };
        let what = place.what.lock().unwrap_or_else(PoisonError::into_inner).take();
        let result = what.map(|what| what());
        *place.result.lock().unwrap_or_else(PoisonError::into_inner) = result;
    }
}

/// Where such a place is, for the other thread. An address and a function promise nothing about how long the place will be there, so nothing
/// of it may still be in use when the channel closes. That is the last thing that happens.
struct Asked {
    at: *const (),
    work: unsafe fn(*const ()),
    _is_over: mpsc::Sender<()>,
}

// SAFETY: what is done and what comes out of it may both go to another thread, and the one that waits touches neither until it is over.
unsafe impl Send for Asked {}

impl Asked {
    fn answer(self) {
        // SAFETY: whoever has made this waits until the channel closes, and it is open as long as this is here.
        unsafe { (self.work)(self.at) }
    }
}

/// The end that waits. However this thread leaves, it does not before the other one is done.
struct Until(mpsc::Receiver<()>);

impl Drop for Until {
    fn drop(&mut self) {
        while self.0.recv().is_ok() {}
    }
}

/// Does this as somebody with these rights, and waits for it. Nothing comes back if that is not possible, or if it has failed.
pub fn with<T: Send, F: FnOnce() -> T + Send>(rights: &Rights, what: F) -> Option<T> {
    let place = Place { what: Mutex::new(Some(what)), result: Mutex::new(None) };
    let (is_over, hear) = mpsc::channel();
    let until = Until(hear);
    let asked = Asked { at: (&raw const place).cast(), work: Place::<F, T>::work, _is_over: is_over };
    let _ = start(Some(rights), "asked", move || asked.answer());
    drop(until);
    place.result.into_inner().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::model::Config;
    use std::{collections::BTreeSet, fs, thread::ThreadId};

    /// Who the kernel says that this thread is: the real, the effective, the saved user and the one for files, the groups, and what it may do and what not.
    fn who() -> (ThreadId, Vec<String>) {
        let about = fs::read_to_string("/proc/thread-self/status").unwrap();
        let of = ["Uid:", "Gid:", "Groups:", "CapPrm:", "CapEff:", "CapBnd:", "SigBlk:", "NoNewPrivs:", "Seccomp:"];
        (thread::current().id(), about.lines().filter(|line| of.iter().any(|name| line.starts_with(name))).map(str::to_owned).collect())
    }

    #[test]
    fn hands_on_who_it_is() {
        let config = Config { user: Some(("nobody".to_owned(), None)), ..Config::default() };
        // Only root can become somebody else.
        let Some(rights) = Rights::find(&config).unwrap() else { return };
        let (_, alone) = with(&rights, who).unwrap();
        assert_ne!(alone, who().1);
        assert!(alone[0].contains("65531") && alone[3].ends_with("\t0000000000000000"), "{alone:?}");
        stay(&rights).unwrap();
        // Somebody else is not made by it, and can only be made by root.
        let daemon = Config { user: Some(("1".to_owned(), None)), ..Config::default() };
        let daemon = Rights::find(&daemon).unwrap().unwrap();
        assert!(with(&daemon, who).unwrap().1[0].contains("\t1\t"));
        let kept = Arc::new(());
        let held = kept.clone();
        assert_eq!(with(&rights, || with(&daemon, move || drop(held))), Some(None));
        assert_eq!(Arc::strong_count(&kept), 1, "nothing of it is left");
        assert_eq!(with(&rights, || daemon.complain(&BTreeSet::new())), Some(None), "nobody has looked");
        let (one, other) = (with(&rights, who).unwrap(), with(&rights, who).unwrap());
        assert!(one.0 != other.0 && one.1 == alone && other.1 == alone, "{one:?} {other:?}");
        // What it does may use what is here, and its end is heard whatever comes.
        let (text, mut length) = ("text".to_owned(), 0);
        assert_eq!(with(&rights, || length = text.len()), Some(()));
        assert_eq!(length, 4);
        let failed = with(&rights, || panic!("{text}"));
        assert_eq!((failed, with(&rights, || 1)), (None::<()>, Some(1)));
        let (say, hear) = mpsc::channel();
        start(Some(&rights), "one", move || say.send((thread::current().name().map(str::to_owned), who().1)).unwrap()).unwrap();
        assert_eq!(hear.recv().unwrap(), (Some("one".to_owned()), alone));
    }
}
