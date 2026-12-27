//! Test-only global allocator that counts heap allocations on request.
//!
//! Counting is opt-in per thread and scoped by [`allocations_during`]: the
//! allocator wrapper forwards every request to [`System`] and only bumps a
//! thread-local counter while the current thread has the gate enabled, so
//! unrelated parallel tests never change a measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::marker::PhantomData;
use std::rc::Rc;

thread_local! {
    static ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

/// Allocator that forwards to `System` and counts while enabled.
pub(crate) struct CountingAllocator;

fn counting() -> bool {
    ENABLED.with(Cell::get)
}

fn record(size: usize) {
    if counting() {
        ALLOCATIONS.with(|count| count.set(count.get().wrapping_add(1)));
        BYTES.with(|bytes| bytes.set(bytes.get().wrapping_add(size)));
    }
}

// SAFETY: every request forwards to the system allocator; the wrapper
// only adds a thread-local count and never changes the allocation.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract and the
        // system allocator is the backend.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from this allocator's `alloc`/`realloc` with the
        // same layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: same contract as `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record(new_size);
        // SAFETY: `ptr` and `layout` satisfy `GlobalAlloc::realloc`'s
        // contract; `new_size` is the requested new layout size.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Run `f` and return its value with the number of heap allocations it made
/// on this thread. Nested scopes restore the outer gate.
pub(crate) fn allocations_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let counter = AllocationCounter::start();
    let value = f();
    let (allocations, _) = counter.finish();
    (value, allocations)
}

/// A scoped allocation count for code that must `await` between the start
/// and the measurement (a sync closure cannot wrap an async body).
///
/// The guard is tied to the thread that started it and is not `Send`.
pub(crate) struct AllocationCounter {
    previous: bool,
    before: usize,
    bytes_before: usize,
    _not_send: PhantomData<Rc<()>>,
}

impl AllocationCounter {
    /// Begin counting allocations made on this thread.
    pub(crate) fn start() -> Self {
        let before = ALLOCATIONS.with(Cell::get);
        let bytes_before = BYTES.with(Cell::get);
        let previous = ENABLED.with(|flag| flag.replace(true));
        Self {
            previous,
            before,
            bytes_before,
            _not_send: PhantomData,
        }
    }

    /// Stop counting; report the allocation count and the bytes requested.
    pub(crate) fn finish(self) -> (usize, usize) {
        let allocations = ALLOCATIONS.with(Cell::get).wrapping_sub(self.before);
        let bytes = BYTES.with(Cell::get).wrapping_sub(self.bytes_before);
        drop(self);
        (allocations, bytes)
    }
}

impl Drop for AllocationCounter {
    fn drop(&mut self) {
        ENABLED.with(|flag| flag.set(self.previous));
    }
}

#[cfg(test)]
mod tests {
    use super::{ALLOCATIONS, AllocationCounter, BYTES, allocations_during, counting, record};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[test]
    fn nested_scopes_restore_the_gate_and_count_bytes() {
        let outer = AllocationCounter::start();
        let inner = AllocationCounter::start();
        std::hint::black_box(Box::new([0u8; 4]));
        let (inner_allocations, inner_bytes) = inner.finish();
        assert_eq!((inner_allocations, inner_bytes), (1, 4));
        assert!(counting());
        std::hint::black_box(Box::new([1u8; 8]));
        let (outer_allocations, outer_bytes) = outer.finish();
        assert_eq!((outer_allocations, outer_bytes), (2, 12));
        assert!(!counting());
    }

    #[test]
    fn panicking_scope_restores_the_previous_gate() {
        let result = std::panic::catch_unwind(|| {
            allocations_during::<()>(|| panic!("scope must unwind"));
        });
        assert!(result.is_err());
        assert!(!counting());

        let outer = AllocationCounter::start();
        let result = std::panic::catch_unwind(|| {
            allocations_during::<()>(|| panic!("nested scope must unwind"));
        });
        assert!(result.is_err());
        assert!(counting());
        let ((), allocations) = allocations_during(|| {
            std::hint::black_box(Box::new([0u8; 5]));
        });
        assert_eq!(allocations, 1);
        let _ = outer.finish();
        assert!(!counting());
    }

    #[test]
    fn counters_are_isolated_per_thread() {
        fn wait_without_allocating(signal: &AtomicBool) {
            for _ in 0..5000 {
                if signal.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            panic!("allocation test synchronization timed out");
        }

        let start = AtomicBool::new(false);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                wait_without_allocating(&start);
                let initial = (ALLOCATIONS.with(Cell::get), BYTES.with(Cell::get));
                let counter = AllocationCounter::start();
                record(64);
                let result = counter.finish();
                done.store(true, Ordering::Release);
                assert_eq!(initial, (0, 0));
                result
            });
            let counter = AllocationCounter::start();
            record(16);
            start.store(true, Ordering::Release);
            wait_without_allocating(&done);
            let main_result = counter.finish();
            let worker_result = worker.join().unwrap();
            assert_eq!(main_result, (1, 16));
            assert_eq!(worker_result, (1, 64));
        });
    }
}
