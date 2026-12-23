/* 사내망 RGM1 송신. 듣는 소켓은 열지 않는다. */
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include "rg_host.h"
#include "rg_msg.h"
#include "rg_sha256.h"
#include "../../contracts/pubkey.h"

#ifndef KEY_WOW64_64KEY
#define KEY_WOW64_64KEY 0x0100
#endif

#define RG_LAN_MAX_DEST 16
#define RG_LAN_DEFAULT_PORT 47821
#define RG_AGENT_VER 1u

typedef struct {
  int enabled;
  int stopped;
  int wsa_ok;
  SOCKET sock;
  uint32_t next_open;
  uint32_t next_addr;
  int fixed_dest;
  int ndest;
  uint32_t dest[RG_LAN_MAX_DEST];
  uint16_t port;
  uint32_t boot_id;
  uint32_t seq;
  uint8_t agent_id[8];
  uint32_t site_id;
  uint8_t os_code;
  int test_flag;
  char host[64];
  int hb_pending;
  uint32_t next_hb;
  int prev_level;
  int alert_phase;
  uint32_t alert_next;
  int clear_phase;
  uint32_t clear_next;
  int tamper_phase;
  uint32_t tamper_next;
  int prev_tamper;
  int32_t total;
  int32_t fam[9];
  int32_t mm60;
  int32_t caps;
} lan_state;

static lan_state st;

static int due(uint32_t now, uint32_t t) { return rg_tick_due(now, t); }

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

static int streq(const char *a, const char *b) {
  while (*a && *a == *b) { a++; b++; }
  return *a == *b;
}

static void field_copy(char *dst, size_t cap, const char *src) {
  size_t i = 0;
  while (i < cap && src[i] != '\0') { dst[i] = src[i]; i++; }
  dst[i] = '\0';
}

static int utf8_from_wide(const wchar_t *w, char *out, int cap) {
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL);
  if (n <= 0) { if (cap > 0) out[0] = '\0'; return 0; }
  return n - 1;
}

static void field_from_wide(char *dst, size_t cap, const wchar_t *w) {
  char tmp[260];
  size_t i = 0;
  if (utf8_from_wide(w, tmp, (int)sizeof tmp) <= 0) { dst[0] = '\0'; return; }
  while (i < cap && tmp[i] != '\0') i++;
  for (size_t k = 0; k < i; k++) dst[k] = tmp[k];
  dst[i] = '\0';
}

static int read_guid_view(REGSAM view, char *out, int cap) {
  HKEY key;
  LONG r;
  DWORD type = 0, cb;
  wchar_t buf[128];
  r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0,
                    KEY_QUERY_VALUE | view, &key);
  if (r != ERROR_SUCCESS) return 0;
  cb = (DWORD)sizeof(buf) - (DWORD)sizeof(wchar_t);
  r = RegQueryValueExW(key, L"MachineGuid", NULL, &type, (LPBYTE)buf, &cb);
  RegCloseKey(key);
  if (r != ERROR_SUCCESS || type != REG_SZ || cb < sizeof(wchar_t)) return 0;
  buf[127] = L'\0';
  if (buf[0] == L'\0') return 0;
  return utf8_from_wide(buf, out, cap) > 0;
}

static int read_machine_guid(char *out, int cap) {
  if (read_guid_view(KEY_WOW64_64KEY, out, cap)) return 1;
  return read_guid_view(0, out, cap);
}

static void make_ids(const rg_cfg *cfg) {
  char site[260];
  char guid[260];
  uint8_t buf[264];
  uint8_t digest[32];
  size_t n, i;
  n = (size_t)utf8_from_wide(cfg->site_name, site, (int)sizeof site);
  st.site_id = rg_crc32((const uint8_t *)site, n);
  if (!read_machine_guid(guid, (int)sizeof guid)) {
    wchar_t name[64];
    DWORD nn = 64;
    if (!GetComputerNameW(name, &nn)) name[0] = L'\0';
    utf8_from_wide(name, guid, (int)sizeof guid);
  }
  n = slen(guid);
  if (n > sizeof buf - 4u) n = sizeof buf - 4u;
  for (i = 0; i < n; i++) buf[i] = (uint8_t)guid[i];
  buf[n] = (uint8_t)st.site_id;
  buf[n + 1] = (uint8_t)(st.site_id >> 8);
  buf[n + 2] = (uint8_t)(st.site_id >> 16);
  buf[n + 3] = (uint8_t)(st.site_id >> 24);
  {
    rg_sha256 s;
    rg_sha256_init(&s);
    rg_sha256_update(&s, buf, n + 4u);
    rg_sha256_final(&s, digest);
  }
  for (i = 0; i < 8; i++) st.agent_id[i] = digest[i];
}

static uint32_t make_boot_id(void) {
  HCRYPTPROV prov;
  uint32_t v = 0;
  if (CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
    if (!CryptGenRandom(prov, (DWORD)sizeof(v), (BYTE *)&v)) v = 0;
    CryptReleaseContext(prov, 0);
  }
  if (v == 0) v = (uint32_t)GetTickCount() ^ 0x9e3779b9u;
  return v;
}

static uint8_t get_os_code(void) {
  OSVERSIONINFOW v;
  uint8_t code = 0;
  v.dwOSVersionInfoSize = sizeof(v);
  if (!GetVersionExW(&v)) return 0;
  if (v.dwMajorVersion == 5u && v.dwMinorVersion >= 1u) code = 51;
  else if (v.dwMajorVersion == 6u && v.dwMinorVersion == 0u) code = 60;
  else if (v.dwMajorVersion == 6u && v.dwMinorVersion == 1u) code = 61;
  else if (v.dwMajorVersion == 6u && v.dwMinorVersion == 2u) code = 62;
  else if (v.dwMajorVersion == 6u && v.dwMinorVersion == 3u) code = 63;
  else if (v.dwMajorVersion == 10u) code = 100;
  return code;
}

static int is_dev_build(void) {
  int i;
  if (RG_PRERELEASE) return 1; /* 출시 열쇠가 있어도 현장 검증 전에는 시험용으로 알린다 */
  for (i = 0; i < 32; i++) if (RG_PUBKEY_REL[i] != 0) return 0;
  return 1;
}

static uint32_t unix_now(void) {
  FILETIME ft;
  uint64_t t;
  GetSystemTimeAsFileTime(&ft);
  t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
  t /= 10000000u;
  if (t < 11644473600ull) return 0;
  return (uint32_t)(t - 11644473600ull);
}

static uint16_t sat16(int32_t v) {
  if (v <= 0) return 0;
  if (v > 65535) return 65535;
  return (uint16_t)v;
}

static const wchar_t *base_name(const wchar_t *p) {
  const wchar_t *b = p;
  while (*p) {
    if (*p == L'\\' || *p == L'/') b = p + 1;
    p++;
  }
  return b;
}

static void build_msg(rg_host *h, rg_msg *m, int type, int level) {
  const rg_cfg *cfg = rg_host_cfg(h);
  const rg_incident *inc = rg_host_incident(h);
  uint32_t mask = 0;
  int i;
  for (i = 0; i < (int)sizeof *m; i++) ((uint8_t *)m)[i] = 0;
  m->type = (uint8_t)type;
  m->level = (uint8_t)level;
  m->flags = (uint8_t)((st.test_flag ? 1 : 0) | (cfg->portable ? 2 : 0));
  m->site_id = st.site_id;
  for (i = 0; i < 8; i++) m->agent_id[i] = st.agent_id[i];
  m->boot_id = st.boot_id;
  m->seq = st.seq;
  m->unix_time = unix_now();
  for (i = 0; i < 9; i++) if (st.fam[i] > 0) mask |= 1u << i;
  m->fam_mask = (uint16_t)mask;
  m->total = sat16(st.total);
  m->mm_60 = sat16(st.mm60);
  m->files_est = inc->files_est >= 65535u ? (uint16_t)65535u : (uint16_t)inc->files_est;
  m->os_code = st.os_code;
  m->src_caps = (uint8_t)(st.caps < 0 ? 0 : st.caps > 255 ? 255 : st.caps);
  m->agent_ver = (uint16_t)RG_AGENT_VER;
  field_copy(m->host, 32, st.host);
  if (inc->nsus > 0) field_from_wide(m->note, 36, base_name(inc->sus[0].image));
}

static int send_content(rg_host *h, int type, int level) {
  const rg_cfg *cfg = rg_host_cfg(h);
  uint8_t pkt[128];
  rg_msg m;
  int attempted = 0, ok = 0, i;
  if (st.sock == INVALID_SOCKET || st.ndest <= 0) {
    rg_host_set_lan(h, -1);
    return -1;
  }
  build_msg(h, &m, type, level);
  rg_msg_put(pkt, &m, cfg->site_key);
  for (i = 0; i < st.ndest; i++) {
    struct sockaddr_in to;
    int r;
    to.sin_family = AF_INET;
    to.sin_port = st.port;
    to.sin_addr.s_addr = st.dest[i];
    for (size_t k = 0; k < sizeof(to.sin_zero); k++) to.sin_zero[k] = 0;
    r = sendto(st.sock, (const char *)pkt, 128, 0, (struct sockaddr *)&to, sizeof(to));
    attempted = 1;
    if (r >= 0) ok = 1;
  }
  if (attempted) st.seq++;
  rg_host_set_lan(h, ok ? 1 : -1);
  return ok ? 1 : -1;
}

static void add_dest(uint32_t a) {
  int i;
  if (st.ndest >= RG_LAN_MAX_DEST) return;
  for (i = 0; i < st.ndest; i++) if (st.dest[i] == a) return;
  st.dest[st.ndest++] = a;
}

/* 0 성공. 255.255.255.255 는 항상 넣고, 인터페이스별 지정 브로드캐스트를 더한다. */
static int refresh_addrs(void) {
  ULONG size = 0;
  DWORD r;
  IP_ADAPTER_INFO *list, *a;
  int directed = 0;
  st.ndest = 0;
  add_dest(0xffffffffu);
  r = GetAdaptersInfo(NULL, &size);
  if (r == ERROR_NO_DATA) return 0;
  if (r != ERROR_BUFFER_OVERFLOW || size == 0) return -1;
  list = (IP_ADAPTER_INFO *)LocalAlloc(LMEM_FIXED, size);
  if (list == NULL) return -1;
  r = GetAdaptersInfo(list, &size);
  if (r != ERROR_SUCCESS) { LocalFree(list); return -1; }
  for (a = list; a != NULL; a = a->Next) {
    IP_ADDR_STRING *ip;
    for (ip = &a->IpAddressList; ip != NULL; ip = ip->Next) {
      uint32_t addr = (uint32_t)inet_addr(ip->IpAddress.String);
      uint32_t mask = (uint32_t)inet_addr(ip->IpMask.String);
      uint32_t bcast;
      if (addr == 0 || addr == 0xffffffffu || mask == 0) continue;
      bcast = addr | ~mask;
      if (bcast == addr) continue;
      add_dest(bcast);
      directed++;
    }
  }
  LocalFree(list);
  return directed > 0 ? 0 : -1;
}

static int net_open(void) {
  WSADATA w;
  SOCKET s;
  int yes = 1;
  u_long nb = 1;
  if (!st.wsa_ok) {
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return -1;
    st.wsa_ok = 1;
  }
  s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET) return -1;
  if (setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&yes, sizeof(yes)) == SOCKET_ERROR ||
      ioctlsocket(s, FIONBIO, &nb) == SOCKET_ERROR) {
    closesocket(s);
    return -1;
  }
  st.sock = s;
  return 0;
}

static void heartbeat(rg_host *h, uint32_t now) {
  int r = send_content(h, 1, st.prev_level);
  st.hb_pending = 0;
  st.next_hb = rg_tick_after(now, r > 0 ? 60000u : 30000u);
}

static int init(rg_host *h) {
  const rg_cfg *cfg = rg_host_cfg(h);
  uint32_t now = rg_tick();
  int port;
  for (size_t i = 0; i < sizeof st; i++) ((uint8_t *)&st)[i] = 0;
  st.sock = INVALID_SOCKET;
  if (!cfg->lan_enable || !cfg->have_site_key) return 0;
  st.enabled = 1;
  port = cfg->lan_port;
  if (port <= 0 || port > 65535) port = RG_LAN_DEFAULT_PORT;
  st.port = htons((uint16_t)port);
  st.test_flag = is_dev_build();
  st.boot_id = make_boot_id();
  st.seq = 1;
  st.hb_pending = 1;
  st.fixed_dest = cfg->lan_dest[0] != L'\0';
  make_ids(cfg);
  st.os_code = get_os_code();
  {
    wchar_t name[64];
    DWORD nn = 64;
    if (!GetComputerNameW(name, &nn)) name[0] = L'\0';
    field_from_wide(st.host, sizeof(st.host) - 1u, name);
  }
  if (st.fixed_dest) {
    char dest[64];
    uint32_t a;
    utf8_from_wide(cfg->lan_dest, dest, (int)sizeof dest);
    a = (uint32_t)inet_addr(dest);
    if (a != 0 && (a != 0xffffffffu || streq(dest, "255.255.255.255"))) {
      st.ndest = 1;
      st.dest[0] = a;
    }
  } else {
    st.next_addr = now; /* 0 은 틱이 2^31 을 넘으면 미래가 된다 */
  }
  if (net_open() == 0) {
    if (!st.fixed_dest) {
      if (refresh_addrs() == 0) st.next_addr = rg_tick_after(now, 60000u);
      else st.next_addr = rg_tick_after(now, 30000u);
    }
    heartbeat(h, now);
  } else {
    st.next_open = rg_tick_after(now, 30000u);
    st.next_addr = rg_tick_after(now, 30000u);
  }
  return 0;
}

static void tick(rg_host *h, uint32_t now) {
  const int32_t *feat;
  int changing, tamper_now, tamper_changing;
  if (!st.enabled) return;
  if (st.sock == INVALID_SOCKET) {
    if (!due(now, st.next_open)) return;
    if (net_open() != 0) { st.next_open = rg_tick_after(now, 30000u); return; }
    st.next_addr = now; /* 바로 주소를 새로 읽는다 */
  }
  if (!st.fixed_dest && due(now, st.next_addr)) {
    if (refresh_addrs() == 0) st.next_addr = rg_tick_after(now, 60000u);
    else st.next_addr = rg_tick_after(now, 30000u);
  }
  if (st.hb_pending) heartbeat(h, now);
  else if (due(now, st.next_hb)) heartbeat(h, now);
  /* 단계가 막 바뀐 틱에서는 옛 예약 대신 on_verdict 가 새 순서를 시작한다. */
  changing = rg_host_incident(h)->level != st.prev_level;
  feat = rg_host_feat(h);
  tamper_now = feat != NULL && feat[38] >= 1;
  tamper_changing = tamper_now != st.prev_tamper;
  if (!changing && st.alert_phase == 1 && due(now, st.alert_next)) {
    send_content(h, 2, st.prev_level);
    st.alert_phase = 2;
    st.alert_next = rg_tick_after(now, 2000u);
  } else if (!changing && st.alert_phase == 2 && due(now, st.alert_next)) {
    send_content(h, 2, st.prev_level);
    st.alert_phase = 3;
    st.alert_next = rg_tick_after(now, 30000u);
  } else if (!changing && st.alert_phase == 3 && st.prev_level >= 2 && due(now, st.alert_next)) {
    send_content(h, 2, st.prev_level);
    st.alert_next = rg_tick_after(now, 30000u);
  }
  if (!changing && st.clear_phase == 1 && due(now, st.clear_next)) {
    send_content(h, 3, st.prev_level);
    st.clear_phase = 2;
    st.clear_next = rg_tick_after(now, 2000u);
  } else if (!changing && st.clear_phase == 2 && due(now, st.clear_next)) {
    send_content(h, 3, st.prev_level);
    st.clear_phase = 3;
  }
  if (!tamper_changing && st.tamper_phase == 1 && due(now, st.tamper_next)) {
    send_content(h, 5, st.prev_level);
    st.tamper_phase = 2;
    st.tamper_next = rg_tick_after(now, 2000u);
  } else if (!tamper_changing && st.tamper_phase == 2 && due(now, st.tamper_next)) {
    send_content(h, 5, st.prev_level);
    st.tamper_phase = 3;
  }
}

static void on_verdict(rg_host *h, const rg_verdict *v, const int32_t feat[RG_NFEAT]) {
  uint32_t now;
  int lvl, tamper, i;
  if (!st.enabled) return;
  st.total = v->total;
  for (i = 0; i < 9; i++) st.fam[i] = v->fam[i];
  st.mm60 = feat != NULL ? feat[9] : 0;
  st.caps = feat != NULL ? feat[36] : 0;
  lvl = v->level;
  now = rg_tick();
  if (lvl >= 2 && (st.prev_level < 2 || (lvl >= 3 && st.prev_level < 3))) {
    st.alert_phase = 1;
    st.alert_next = rg_tick_after(now, 1000u);
    send_content(h, 2, lvl);
  }
  if (st.prev_level >= 2 && lvl == 0) {
    st.clear_phase = 1;
    st.clear_next = rg_tick_after(now, 1000u);
    send_content(h, 3, lvl);
  }
  if (lvl < 2) st.alert_phase = 0;
  if (lvl != 0) st.clear_phase = 0;
  tamper = feat != NULL && feat[38] >= 1;
  if (tamper && !st.prev_tamper) {
    st.tamper_phase = 1;
    st.tamper_next = rg_tick_after(now, 1000u);
    send_content(h, 5, lvl);
  }
  st.prev_tamper = tamper;
  st.prev_level = lvl;
}

static void lan_shutdown(rg_host *h) {
  if (!st.enabled || st.stopped) return;
  st.stopped = 1;
  if (st.sock == INVALID_SOCKET) net_open();
  if (st.sock != INVALID_SOCKET) {
    if (st.ndest <= 0 && !st.fixed_dest) refresh_addrs();
    send_content(h, 4, st.prev_level);
    closesocket(st.sock);
    st.sock = INVALID_SOCKET;
  }
  if (st.wsa_ok) { WSACleanup(); st.wsa_ok = 0; }
}

const rg_module rg_mod_lan = { "lan", init, tick, on_verdict, lan_shutdown };