# Put and push at capacity two

    >>> (lambda put_push: (
    ...     put_push(0, (10, 20), 9, 30),
    ...     put_push(None, (10,), 0, 10),
    ... ))(lambda old, q, value, item:
    ...     ("Full", old, q) if len(q) >= 2 else
    ...     ("Ok", value, q + (item,)))
    (('Full', 0, (10, 20)), ('Ok', 0, (10, 10)))
