//! Memory that goes from one request to the next. What was used a moment ago is still in the cache of the processor, and a
//! connection that waits holds none of it.
use crate::runtime;
use std::{
    alloc::Layout,
    future::Future,
    mem,
    ops::{Deref, DerefMut},
    pin::Pin,
    ptr::NonNull,
    task::{Context, Poll},
};

/// Something in such memory, as a box holds it.
pub struct Reused<T: ?Sized>(NonNull<T>);

/// Such memory for something that does not exist yet.
pub struct Room<T>(NonNull<T>);

impl<T> Reused<T> {
    /// Comes before what is to be put into it, as in `Reused::room().fill(it)`. So the compiler can make it there at once. Otherwise it
    /// would be made on the stack and copied, and with some of them these are thousands of bytes for each request.
    #[inline(always)]
    pub fn room() -> Room<T> {
        Room(runtime::spare_room(Layout::new::<T>()).cast())
    }
}

impl<T> Reused<T> {
    /// The same for what only some requests need. It is made in a call of its own, so that the others do not hold the stack for it while
    /// they do something else.
    #[inline(never)]
    pub fn beside(make: impl FnOnce() -> T) -> Self {
        Self::room().fill(make())
    }

    /// Takes it out, and gives the memory back.
    #[inline(always)]
    pub fn take(self) -> T {
        let place = self.0;
        mem::forget(self);
        // SAFETY: from here on nobody else has it, and the room was made for this layout.
        unsafe {
            let it = place.read();
            runtime::keep_room(place.cast(), Layout::new::<T>());
            it
        }
    }
}

impl<T> Room<T> {
    #[inline(always)]
    pub fn fill(self, it: T) -> Reused<T> {
        let place = self.0;
        mem::forget(self);
        // SAFETY: the room is as large as it has to be, and nobody else has it.
        unsafe { place.write(it) };
        Reused(place)
    }
}

impl<T> Drop for Room<T> {
    fn drop(&mut self) {
        // SAFETY: nothing was put into it, and it was made for this layout.
        unsafe { runtime::keep_room(self.0.cast(), Layout::new::<T>()) };
    }
}

impl<F: Future<Output = ()> + 'static> Reused<F> {
    pub fn into_task(self) -> Reused<dyn Future<Output = ()>> {
        let place = self.0;
        mem::forget(self);
        Reused(place)
    }
}

impl<T: ?Sized> Deref for Reused<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: it is there until this is dropped.
        unsafe { self.0.as_ref() }
    }
}

impl<T: Unpin + ?Sized> DerefMut for Reused<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, and nobody else has it.
        unsafe { self.0.as_mut() }
    }
}

// Whatever happens to this, what it points to stays where it is.
impl<T: ?Sized> Unpin for Reused<T> {}

impl<F: Future + ?Sized> Future for Reused<F> {
    type Output = F::Output;

    // Whoever calls this must not make room for all that lies behind it. A worker did, 190 KB on its stack.
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: it stays where it is until it is dropped.
        unsafe { Pin::new_unchecked(self.0.as_mut()) }.poll(context)
    }
}

impl<T: ?Sized> Drop for Reused<T> {
    fn drop(&mut self) {
        let layout = Layout::for_value(&**self);
        // SAFETY: nobody can use it any more, and the room was made for this layout.
        unsafe {
            self.0.drop_in_place();
            runtime::keep_room(self.0.cast(), layout);
        }
    }
}

/// What has nothing in it at first.
pub trait Empty: Sized + Unpin {
    const EMPTY: Self;

    /// The same for everybody who only reads.
    fn empty<'a>() -> &'a Self
    where
        Self: 'a;
}

/// What most requests never need. It gets memory when somebody writes to it for the first time, and is read as empty until then. So the others are
/// smaller while they wait.
pub struct Seldom<T>(Option<Reused<T>>);

impl<T: Empty> Seldom<T> {
    pub const EMPTY: Self = Self(None);

    /// For whoever puts something in.
    pub fn own(&mut self) -> &mut T {
        self.0.get_or_insert_with(|| Reused::beside(|| T::EMPTY))
    }

    /// For whoever takes something out or clears it: without memory there is nothing to do.
    pub fn there(&mut self) -> Option<&mut T> {
        self.0.as_deref_mut()
    }
}

impl<T: Empty> Deref for Seldom<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_deref().unwrap_or_else(T::empty)
    }
}
