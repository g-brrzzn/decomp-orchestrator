// SPDX-License-Identifier: AGPL-3.0-or-later
// Switches the compiler dispatches through a table in forms read from the function's whole graph: the image base held
// in a register set before a loop, and a dispatch reached again from inside the loop through a guard of its own.

struct Machine {
    int mode;
    int left;
    int acc;
    unsigned char kind;
    unsigned char pad[3];
    int steps;
};

extern "C" __declspec(noinline) int Drain(Machine* m, int stop)
{
    int n = 0;
    while (m->kind != stop) {
        switch (m->kind) {
        case 0: m->acc += 3; m->kind = 2; break;
        case 1: m->acc ^= 5; m->kind = 4; break;
        case 2: m->acc *= 7; m->kind = 1; break;
        case 3: m->acc -= 11; m->kind = 0; break;
        case 4: m->acc += m->steps; m->kind = 6; break;
        case 5: m->acc >>= 1; m->kind = 3; break;
        case 6: m->acc |= 64; m->kind = 5; break;
        default: m->kind = (unsigned char)stop; break;
        }
        n++;
    }
    return n;
}

extern "C" __declspec(noinline) int Run(Machine* m, const unsigned char* in, int len)
{
    int i = 0;
    for (;;) {
        switch (m->mode) {
        case 100: if (i >= len) return m->acc; m->acc += in[i++]; m->mode = 101; break;
        case 101: m->acc *= 3; m->mode = m->acc & 1 ? 102 : 103; break;
        case 102: m->left--; m->mode = m->left > 0 ? 100 : 105; break;
        case 103: m->acc ^= 0x55; m->mode = 104; break;
        case 104: m->steps++; m->mode = 100; continue;
        case 105: return -m->acc;
        case 106: m->acc = 0; m->mode = 100; break;
        default: return -1;
        }
        m->steps += 2;
    }
}
