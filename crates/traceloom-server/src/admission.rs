use std::{collections::HashMap, sync::Mutex, time::Instant};

use tokio::sync::{Semaphore, SemaphorePermit};
use traceloom_core::CoreError;

const BODY_BUDGET: usize = 4 * 1024 * 1024;
const SECOND: u128 = 1_000_000_000;

pub(crate) struct Admission {
    bodies: Semaphore,
    rates: [u64; 2],
    products: Mutex<HashMap<String, Buckets>>,
}

// Fixed point in billionths of a token. Both costs settle under one lock.
struct Buckets {
    at: Instant,
    credit: [u128; 2],
}

impl Admission {
    pub fn new(events: u64, bytes: u64) -> Result<Self, CoreError> {
        if events == 0 || bytes == 0 {
            return Err(CoreError::ValidationFailed);
        }
        Ok(Self {
            bodies: Semaphore::new(BODY_BUDGET),
            rates: [events, bytes],
            products: Mutex::default(),
        })
    }

    pub fn reserve(&self, bytes: usize) -> Result<SemaphorePermit<'_>, CoreError> {
        let count = u32::try_from(bytes.max(1)).map_err(|_| CoreError::Overloaded)?;
        self.bodies
            .try_acquire_many(count)
            .map_err(|_| CoreError::Overloaded)
    }

    pub fn charge(&self, product: &str, bytes: usize) -> Result<(), CoreError> {
        let mut products = self.products.lock().map_err(|_| CoreError::Overloaded)?;
        let now = Instant::now();
        let burst = self.rates.map(|rate| u128::from(rate) * SECOND * 2);
        let buckets = products.entry(product.to_owned()).or_insert(Buckets {
            at: now,
            credit: burst,
        });
        let elapsed = now.duration_since(buckets.at).as_nanos().min(2 * SECOND);
        buckets.at = now;
        let cost = [SECOND, bytes as u128 * SECOND];
        for (index, credit) in buckets.credit.iter_mut().enumerate() {
            *credit = (*credit + elapsed * u128::from(self.rates[index])).min(burst[index]);
        }
        if buckets
            .credit
            .iter()
            .zip(cost)
            .any(|(have, need)| *have < need)
        {
            return Err(CoreError::RateLimited);
        }
        for (credit, need) in buckets.credit.iter_mut().zip(cost) {
            *credit -= need;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_bodies_cannot_exceed_four_mib() -> Result<(), CoreError> {
        let admission = Admission::new(1, 1)?;
        let held = admission.reserve(4 * 1024 * 1024)?;
        assert!(matches!(admission.reserve(1), Err(CoreError::Overloaded)));
        drop(held);
        drop(admission.reserve(1)?);
        Ok(())
    }
}
