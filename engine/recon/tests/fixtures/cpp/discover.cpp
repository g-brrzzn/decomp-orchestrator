// SPDX-License-Identifier: AGPL-3.0-or-later
// Functions an executable reaches in every way but by name: called directly, only through a table of pointers, never at
// all (kept by /OPT:NOREF), split into several unwind entries, and dispatching through a jump table.

typedef int (*Op)(int, int);

extern "C" int Add(int a, int b) { return a + b; }
extern "C" int Sub(int a, int b) { return a - b; }
extern "C" int Mul(int a, int b) { return a * b; }

extern "C" __declspec(noinline) int Unused(int a) { return a * 7 + 3; }

// one after another, and nothing leads to any: more of them than the rounds the search makes
#define GETTER(k) extern "C" __declspec(noinline) int Get##k(const int* p) { return p[k] + k; }
GETTER(1) GETTER(2) GETTER(3) GETTER(4) GETTER(5) GETTER(6) GETTER(7) GETTER(8) GETTER(9) GETTER(10) GETTER(11) GETTER(12)

extern "C" Op const g_ops[3] = {Add, Sub, Mul};

extern "C" __declspec(noinline) int Leaf(int a) { return a ^ 0x55; }

extern "C" __declspec(noinline) int Apply(int k, int a, int b) { return g_ops[k % 3](a, b) + Leaf(a); }

extern "C" __declspec(noinline) int Pick(int k, int a)
{
    switch (k) {
    case 0: return a + 11;
    case 1: return a * 13;
    case 2: return a - 17;
    case 3: return a ^ 19;
    case 4: return a << 3;
    case 5: return a >> 2;
    default: return 0;
    }
}

extern "C" __declspec(noinline) int Many(int* p, int n, int (*f)(int))
{
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += f(p[i]);
        if (s > 1000) {
            s = Apply(i, s, p[i]);
        }
    }
    return s + Pick(n, s);
}
