//! Rule lookup state shared by the search tabs.

use std::collections::BTreeSet;

use crate::policy_index::{Direction, KindFilter, PolicyIndex, RuleHit, RuleQuery};

/// A value recomputed only when its key changes.
pub(crate) struct Cached<K, V> {
    key: Option<K>,
    value: V,
}

impl<K, V: Default> Default for Cached<K, V> {
    fn default() -> Self {
        Self {
            key: None,
            value: V::default(),
        }
    }
}

impl<K: PartialEq, V> Cached<K, V> {
    /// Recomputes the value if `key` changed; returns whether it did.
    pub(crate) fn update(&mut self, key: K, compute: impl FnOnce(&K) -> V) -> bool {
        if self.key.as_ref() == Some(&key) {
            return false;
        }
        self.value = compute(&key);
        self.key = Some(key);
        true
    }

    pub(crate) fn value(&self) -> &V {
        &self.value
    }

    /// Key of the current value, `None` until the first update.
    pub(crate) fn key(&self) -> Option<&K> {
        self.key.as_ref()
    }
}

/// Options of a rule lookup, as edited in the UI.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct QueryOptions {
    pub(crate) direction: Direction,
    pub(crate) kinds: KindFilter,
    pub(crate) classes: BTreeSet<String>,
    /// Any of them.
    pub(crate) perms: BTreeSet<String>,
    pub(crate) expand_subject: bool,
    pub(crate) expand_other: bool,
}

impl QueryOptions {
    pub(crate) fn new(direction: Direction) -> Self {
        Self {
            direction,
            kinds: KindFilter::default(),
            classes: BTreeSet::new(),
            perms: BTreeSet::new(),
            expand_subject: true,
            expand_other: false,
        }
    }

    /// Runs the lookup of `subject` with these options.
    pub(crate) fn run(&self, index: &PolicyIndex, subject: &str) -> Vec<RuleHit> {
        let classes = as_strs(&self.classes);
        let perms = as_strs(&self.perms);
        index.query(&RuleQuery {
            subject,
            direction: self.direction,
            expand_subject: self.expand_subject,
            expand_other: self.expand_other,
            kinds: self.kinds,
            classes: &classes,
            perms: &perms,
        })
    }
}

/// Key of cached rule lookups: project generation, subject and options.
pub(crate) type HitsKey = (u64, String, QueryOptions);

/// Borrows the names of a set picked in the UI.
pub(crate) fn as_strs(set: &BTreeSet<String>) -> Vec<&str> {
    set.iter().map(String::as_str).collect()
}

#[cfg(test)]
mod tests {
    use super::Cached;

    #[test]
    fn cache_recomputes_only_on_key_change() {
        let mut cache: Cached<u8, u32> = Cached::default();
        assert!(cache.update(1, |_| 10));
        assert!(!cache.update(1, |_| unreachable!()));
        assert!(cache.update(2, |_| 20));
        assert_eq!(*cache.value(), 20);
    }
}
