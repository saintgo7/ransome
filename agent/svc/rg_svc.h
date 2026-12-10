#ifndef RG_SVC_H
#define RG_SVC_H
/* 설치·서비스·사건 기록이 함께 쓰는 작은 도구 */
#include <stddef.h>
#include <stdint.h>

#define RG_SVC_NAME L"RansomeGuard"
#define RG_SVC_RUN_VALUE L"Ransome"
#define RG_SVC_DIR_NAME L"Ransome"
#define RG_SVC_EXE_NAME L"rgagent.exe"
#define RG_SVC_INI_NAME L"rg.ini"
#define RG_SVC_RUN_KEY L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"

int rg_u_w2u(const wchar_t *w, char *out, int cap);
int rg_u_u2w(const char *s, wchar_t *out, int cap);
void rg_u_line(const char *s);
void rg_u_zero(void *p, size_t n);
int rg_u_priv(const wchar_t *name, int enable);
int rg_u_join(wchar_t *out, int cap, const wchar_t *a, const wchar_t *b);
int rg_u_install_dir(wchar_t *out, int cap);
int rg_u_incidents_dir(wchar_t *out, int cap);
int rg_u_ensure_install_dir(void);
int rg_u_ensure_incidents(void);
int rg_u_read_pin_hash(const wchar_t *ini, unsigned char out[32]);
int rg_u_is_admin(void);
int rg_u_is_decoy(const wchar_t *path); /* C6 의 미끼와 내용이 똑같으면 1 */
int rg_u_vista_plus(void);
uint64_t rg_u_unix_ms(void);
void rg_u_hex8(wchar_t *out, uint32_t v);
#endif