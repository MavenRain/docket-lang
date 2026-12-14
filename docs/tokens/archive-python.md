# Archive one item

    >>> (lambda archive: (
    ...     archive(0, (10, 20)),
    ...     archive(None, (10, 20)),
    ...     archive(0, ()),
    ... ))(lambda old, q:
    ...     ("Ok", None, old, q) if not q else
    ...     ("Occupied", None, old, q) if old is not None else
    ...     ("Ok", q[0], q[0], q[1:]))
    (('Occupied', None, 0, (10, 20)), ('Ok', 10, 10, (20,)), ('Ok', None, 0, ()))
