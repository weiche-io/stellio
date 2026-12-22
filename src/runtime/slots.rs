//! reuse operation indices without letting stale queue entries reach a new owner.
use slab::Slab;

// keep the high byte for socket opcodes and the UDP namespace. generation
// zero is reserved for control and physical relay tags.
const SHIFT: u32 = 24;
const MASK: u64 = (1 << SHIFT) - 1;

pub struct Slots<T> {
    entries: Slab<(u64, T)>,
    generations: Vec<u32>,
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self { entries: Slab::new(), generations: Vec::new() }
    }
}

impl<T> Slots<T> {
    pub fn insert(&mut self, kind: u64, value: T) -> u64 {
        let slot = self.entries.vacant_entry();
        let index = slot.key();
        // truncating a live index would alias a different descriptor.
        assert!(index <= MASK as usize, "socket slot space exhausted");
        if index == self.generations.len() {
            self.generations.push(0);
        }
        let generation = &mut self.generations[index];
        // terminal completion precedes reuse. queued tombstones only live
        // until the next command batch and cannot span a full generation wrap.
        *generation = generation.wrapping_add(1).max(1);
        let tag = kind | (u64::from(*generation) << SHIFT) | index as u64;
        slot.insert((tag, value));
        tag
    }

    pub fn get(&self, tag: u64) -> Option<&T> {
        let (key, entry) = self.entries.get((tag & MASK) as usize)?;
        (*key == tag).then_some(entry)
    }

    pub fn get_mut(&mut self, tag: u64) -> Option<&mut T> {
        let (key, entry) = self.entries.get_mut((tag & MASK) as usize)?;
        (*key == tag).then_some(entry)
    }

    pub fn remove(&mut self, tag: u64) -> Option<T> {
        self.get(tag)?;
        Some(self.entries.remove((tag & MASK) as usize).1)
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)> {
        self.entries.iter().map(|(_, (key, entry))| (*key, entry))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (u64, &mut T)> {
        self.entries.iter_mut().map(|(_, (key, entry))| (*key, entry))
    }
}

#[test]
fn retired_tag_cannot_reach_reused_slot() {
    let mut slots = Slots::default();
    let old = slots.insert(0, 3);
    slots.remove(old);
    let next = slots.insert(0, 4);
    // a queued cancellation and a stale lookup must both miss the new user.
    assert_eq!(old & MASK, next & MASK);
    assert!(slots.get_mut(old).is_none());
    assert!(slots.remove(old).is_none());
    assert_eq!(slots.get(next), Some(&4));
}
