//! Runtime-free async combinators for native (`Send`) and `wasm32` (`?Send`) targets.
//!
//! All helpers use `core::future::poll_fn` and `core::pin::pin!` so the crate stays
//! free of async runtime dependencies (`tokio`, `futures`, etc.).

use core::future::Future;
use core::pin::pin;
use core::task::Poll;

/// Default bounded concurrency for directory and Space fan-out operations.
pub(crate) const DEFAULT_CONCURRENCY: usize = 8;

/// Polls two futures concurrently to completion without an async runtime.
pub(crate) async fn join2<F1, F2>(f1: F1, f2: F2) -> (F1::Output, F2::Output)
where
    F1: Future,
    F2: Future,
{
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut out1: Option<F1::Output> = None;
    let mut out2: Option<F2::Output> = None;

    core::future::poll_fn(|cx| {
        if out1.is_none()
            && let Poll::Ready(val) = f1.as_mut().poll(cx)
        {
            out1 = Some(val);
        }
        if out2.is_none()
            && let Poll::Ready(val) = f2.as_mut().poll(cx)
        {
            out2 = Some(val);
        }
        if out1.is_some() && out2.is_some() {
            Poll::Ready((
                out1.take().expect("f1 completed"),
                out2.take().expect("f2 completed"),
            ))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Polls three futures concurrently to completion without an async runtime.
pub(crate) async fn join3<F1, F2, F3>(
    f1: F1,
    f2: F2,
    f3: F3,
) -> (F1::Output, F2::Output, F3::Output)
where
    F1: Future,
    F2: Future,
    F3: Future,
{
    let mut f1 = pin!(f1);
    let mut f2 = pin!(f2);
    let mut f3 = pin!(f3);
    let mut out1: Option<F1::Output> = None;
    let mut out2: Option<F2::Output> = None;
    let mut out3: Option<F3::Output> = None;

    core::future::poll_fn(|cx| {
        if out1.is_none()
            && let Poll::Ready(val) = f1.as_mut().poll(cx)
        {
            out1 = Some(val);
        }
        if out2.is_none()
            && let Poll::Ready(val) = f2.as_mut().poll(cx)
        {
            out2 = Some(val);
        }
        if out3.is_none()
            && let Poll::Ready(val) = f3.as_mut().poll(cx)
        {
            out3 = Some(val);
        }
        if out1.is_some() && out2.is_some() && out3.is_some() {
            Poll::Ready((
                out1.take().expect("f1 completed"),
                out2.take().expect("f2 completed"),
                out3.take().expect("f3 completed"),
            ))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Runs `make_future` over `items` with at most `concurrency` futures polled in flight,
/// returning outputs in exact input order and short-circuiting on the first `Err`.
/// Works on both native and `wasm32` without requiring an async runtime dependency.
pub(crate) async fn map_bounded<'a, I, O, E, F, Fut>(
    items: Vec<I>,
    concurrency: usize,
    mut make_future: F,
) -> core::result::Result<Vec<O>, E>
where
    F: FnMut(I) -> Fut,
    Fut: Future<Output = core::result::Result<O, E>> + 'a,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let limit = concurrency.max(1);
    let len = items.len();
    let mut results: Vec<Option<O>> = (0..len).map(|_| None).collect();
    let mut iter = items.into_iter().enumerate();
    let mut in_flight = Vec::with_capacity(len.min(limit));

    while in_flight.len() < limit {
        let Some((idx, item)) = iter.next() else {
            break;
        };
        in_flight.push((idx, Box::pin(make_future(item))));
    }

    while !in_flight.is_empty() {
        let (done_pos, outcome) = core::future::poll_fn(|cx| {
            for (pos, (_, fut)) in in_flight.iter_mut().enumerate() {
                if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                    return Poll::Ready((pos, res));
                }
            }
            Poll::Pending
        })
        .await;
        let (idx, _) = in_flight.swap_remove(done_pos);
        results[idx] = Some(outcome?);
        if let Some((new_idx, item)) = iter.next() {
            in_flight.push((new_idx, Box::pin(make_future(item))));
        }
    }

    Ok(results
        .into_iter()
        .map(|slot| slot.expect("every bounded fan-out slot completes"))
        .collect())
}

/// Runs `make_future` over `items` with at most `concurrency` futures polled in flight,
/// collecting every output in exact input order without short-circuiting.
pub(crate) async fn map_bounded_all<'a, I, O, F, Fut>(
    items: Vec<I>,
    concurrency: usize,
    mut make_future: F,
) -> Vec<O>
where
    F: FnMut(I) -> Fut,
    Fut: Future<Output = O> + 'a,
{
    if items.is_empty() {
        return Vec::new();
    }
    let limit = concurrency.max(1);
    let len = items.len();
    let mut results: Vec<Option<O>> = (0..len).map(|_| None).collect();
    let mut iter = items.into_iter().enumerate();
    let mut in_flight = Vec::with_capacity(len.min(limit));

    while in_flight.len() < limit {
        let Some((idx, item)) = iter.next() else {
            break;
        };
        in_flight.push((idx, Box::pin(make_future(item))));
    }

    while !in_flight.is_empty() {
        let (done_pos, outcome) = core::future::poll_fn(|cx| {
            for (pos, (_, fut)) in in_flight.iter_mut().enumerate() {
                if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                    return Poll::Ready((pos, res));
                }
            }
            Poll::Pending
        })
        .await;
        let (idx, _) = in_flight.swap_remove(done_pos);
        results[idx] = Some(outcome);
        if let Some((new_idx, item)) = iter.next() {
            in_flight.push((new_idx, Box::pin(make_future(item))));
        }
    }

    results
        .into_iter()
        .map(|slot| slot.expect("every bounded fan-out slot completes"))
        .collect()
}
