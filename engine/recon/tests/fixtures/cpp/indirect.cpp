// SPDX-License-Identifier: AGPL-3.0-or-later
// Calls through values: a callback with its context, a table of operations, and a pointer called twice.

typedef int (*Op)(int, int);

struct Hook {
    int (*fire)(void*, int);
    void* context;
};

extern "C" __declspec(noinline) int Fire(Hook* h, int x)
{
    if (h->fire == nullptr) {
        return -1;
    }
    return h->fire(h->context, x) * 3;
}

extern "C" __declspec(noinline) int Twice(Op f, int a)
{
    return f(a, 1) + f(a, 2);
}

extern "C" __declspec(noinline) int Release(Hook* h, void* p)
{
    if (h != nullptr && h->fire != nullptr) {
        h->fire(p, 0);
        h->fire = nullptr;
    }
    return 0;
}
