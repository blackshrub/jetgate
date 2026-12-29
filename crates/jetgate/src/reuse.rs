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

impl<T> Reused<T> {
    #[inline(always)]
    pub fn new(it: T) -> Self {
        let place = runtime::spare_room(Layout::new::<T>()).cast();
        // SAFETY: the room is as large as it has to be, and nobody else has it.
        unsafe { place.write(it) };
        Self(place)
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
