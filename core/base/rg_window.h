#ifndef RG_WINDOW_H
#define RG_WINDOW_H

#include <stdint.h>

typedef struct { uint32_t bucket[60]; uint32_t head_sec; uint32_t head_ms; uint8_t started; } rg_window;

void rg_window_init(rg_window *w);
void rg_window_add(rg_window *w, uint32_t now_ms, uint32_t count);
uint32_t rg_window_sum(rg_window *w, uint32_t now_ms, uint32_t seconds);

#endif /* RG_WINDOW_H */