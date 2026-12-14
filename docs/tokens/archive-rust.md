# Archive one item

```rust
let archive = |old: Option<u64>, q: &[u64]| match (old, q.split_first()) {
    (_, None) => ("Ok", None, old, q.to_vec()),
    (Some(_), _) => ("Occupied", None, old, q.to_vec()),
    (None, Some((&a, tail))) => ("Ok", Some(a), Some(a), tail.to_vec()),
};
assert_eq!(archive(Some(0), &[10, 20]), ("Occupied", None, Some(0), vec![10, 20]));
assert_eq!(archive(None, &[10, 20]), ("Ok", Some(10), Some(10), vec![20]));
assert_eq!(archive(Some(0), &[]), ("Ok", None, Some(0), vec![]));
```
