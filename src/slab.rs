//! Index-addressed storage with generation counters, so epoll tokens and timers that outlive an entry
//! never reach the entry that reuses its slot.

pub struct Slab<T> {
    slots: Vec<(u32, Option<T>)>,
    free: Vec<usize>,
}

impl<T> Slab<T> {
    pub fn new() -> Slab<T> {
        Slab { slots: Vec::new(), free: Vec::new() }
    }

    pub fn insert(&mut self, value: T) -> (usize, u32) {
        match self.free.pop() {
            Some(idx) => {
                self.slots[idx].1 = Some(value);
                (idx, self.slots[idx].0)
            }
            None => {
                self.slots.push((0, Some(value)));
                (self.slots.len() - 1, 0)
            }
        }
    }

    pub fn get(&self, idx: usize, generation: u32) -> Option<&T> {
        match self.slots.get(idx) {
            Some((g, Some(value))) if *g == generation => Some(value),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, idx: usize, generation: u32) -> Option<&mut T> {
        match self.slots.get_mut(idx) {
            Some((g, Some(value))) if *g == generation => Some(value),
            _ => None,
        }
    }

    /// Every live entry, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().filter_map(|(_, value)| value.as_ref())
    }

    pub fn remove(&mut self, idx: usize) -> Option<T> {
        let slot = self.slots.get_mut(idx)?;
        let value = slot.1.take()?;
        slot.0 = slot.0.wrapping_add(1);
        self.free.push(idx);
        Some(value)
    }
}
