# Put and push at capacity two

```rust
let put_push = |old: Option<u64>, mut q: Vec<u64>, value, item| {
    if q.len() >= 2 {
        ("Full", old, q)
    } else {
        q.push(item);
        ("Ok", Some(value), q)
    }
};
assert_eq!(put_push(Some(0), vec![10, 20], 9, 30), ("Full", Some(0), vec![10, 20]));
assert_eq!(put_push(None, vec![10], 0, 10), ("Ok", Some(0), vec![10, 10]));
```
