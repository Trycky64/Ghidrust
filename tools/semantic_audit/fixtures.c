/* Synthetic fixtures for the structuring semantic audit (original code, Apache-2.0). */
extern int ext(int);
extern volatile int sink;

int f_multi_exit(int n, int k) { int s = 0; for (int i = 0; i < n; i++) { if (i == k) break; if (s > 1000) return -1; s += i; if (i == 7) continue; s ^= i; } return s; }
int f_nested(int n, int m) { int s = 0; for (int i = 0; i < n; i++) for (int j = 0; j < m; j++) { if (i * j == 42) goto out; s += i ^ j; } out: return s; }
int f_while_break(int n) { int s = 0; while (n > 0) { if (n & 1) s += n; else if (n == 6) break; n--; } return s; }
int f_dowhile(int n) { int s = 0; do { s += n; if (s > 100) break; n--; } while (n > 0); return s; }
int f_early(int a, int b, int c) { if (a == 1) return 10; if (b == 2) return 20; if (c == 3) return 30; if (a + b == c) return 40; return 0; }
int f_diamond(int a) { int r; if (a > 3) r = a * 2; else r = a + 7; return r; }
int f_elseif(int a) { if (a < 0) return -1; else if (a == 0) return 0; else if (a < 10) return 1; else if (a < 100) return 2; return 3; }
int f_switch(int a) { switch (a) { case 0: return 5; case 1: return 6; case 2: ext(2); return 7; case 3: return 8; case 4: ext(4); break; case 5: return 9; case 6: return 11; default: return 99; } return ext(a); }
int f_switch_fall(int a) { int r = 0; switch (a) { case 0: r += 1; case 1: r += 2; break; case 2: r += 4; case 3: r += 8; default: r += 16; } return r; }
int f_goto_heavy(int a) { int r = 0; if (a == 0) goto l3; l1: r += a; if (r > 50) goto l4; if (a & 1) goto l2; r++; goto l1; l2: r += 3; a--; if (a > 0) goto l1; l3: r ^= 5; if (r == 7) goto l1; l4: return r; }
int f_irreducible(int a, int b) { int r = 0; if (a) goto B; A: r += 1; if (r > 20) return r; B: r += 2; if (b-- > 0) goto A; return r; }
int f_logic(int a, int b, int c) { if ((a && b) || c) return ext(1); if (a || (b && !c)) return ext(2); return 3; }
int f_calls(int a) { int s = 0; for (int i = 0; i < a; i++) { s += ext(i); if (s < 0) return -1; } if (s == 5) return ext(s); return s; }
int f_infinite(int a) { for (;;) { a = ext(a); if (a == 3) return a; if (a == 9) break; } return a + 1; }
int f_loop_in_if(int a, int n) { int s = 0; if (a) { for (int i = 0; i < n; i++) { s += i; if (s == 77) return s; } } else { while (n--) s += 2; } return s + 1; }
int f_state(int s) { int c = 0; for (;;) { switch (s) { case 0: s = 1; break; case 1: s = ext(c++); break; case 2: return c; case 3: s = 0; break; default: return -1; } if (c > 50) return -2; } }
int f_cont_nested(int n) { int s = 0; for (int i = 0; i < n; i++) { for (int j = 0; j < i; j++) { if (j == 3) continue; if (j == 5) break; s += j; } if (i == 9) continue; s++; } return s; }
int f_ret_in_loop_chain(int a, int b) { for (int i = 0; i < a; i++) { if (i == b) return 1; if (i == b + 1) return 2; if (i == b + 2) return 3; } return 0; }
int f_cascade(int a, int b, int c, int d) { int r = 0; if (a) { if (b) { if (c) { r = 1; } else { r = 2; } if (d) r += 4; } else { r = 3; } } else if (c) { r = d ? 5 : 6; } return r; }
