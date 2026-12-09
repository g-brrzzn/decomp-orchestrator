// SPDX-License-Identifier: AGPL-3.0-or-later
// Variadic functions of the image's own, and calls of them: integers, a double, a pointer, an argument on the stack.

#include <stdarg.h>

extern "C" __declspec(noinline) int Sum(int n, ...)
{
    va_list ap;
    va_start(ap, n);
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += va_arg(ap, int);
    }
    va_end(ap);
    return s;
}

extern "C" __declspec(noinline) double Avg(int n, ...)
{
    va_list ap;
    va_start(ap, n);
    double s = 0;
    for (int i = 0; i < n; i++) {
        s += va_arg(ap, double);
    }
    va_end(ap);
    return n ? s / n : 0.0;
}

extern "C" __declspec(noinline) int Pair(int a, int b)
{
    return Sum(2, a, b) + 1;
}

extern "C" __declspec(noinline) double Twice(double x)
{
    return Avg(1, x * 2.0);
}

extern "C" __declspec(noinline) int Count(const char* p)
{
    return Sum(1, p[0]) * 3;
}

extern "C" __declspec(noinline) int Four(int a, int b, int c, int d)
{
    return Sum(4, a, b, c, d);
}
