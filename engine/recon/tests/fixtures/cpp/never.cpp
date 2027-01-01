// Apart from its callers, so that the compiler does not know there that it never comes back.
struct Pair {
    long long a;
    long long b;
};

extern "C" void Read(Pair* p, int n);

extern "C" int Thrown(Pair* p)
{
    p->a = 0;
    for (;;)
        Read(p, 1);
}
