/* 경고 화면 그리기. 작업장 안전표지의 약속을 따른다:
   파란 원 = 할 일, 빨간 금지 표지 = 하지 말 일, 노란 바탕의 빨간 단추 = 비상 정지 */
#include <string.h>
#include "rg_strings.h"
#include "rg_ui_int.h"

#define INK RGB(0x16, 0x24, 0x2D)
#define PAPER RGB(0xEE, 0xF2, 0xF4)
#define WHITE RGB(0xFF, 0xFF, 0xFF)
#define BLACK RGB(0, 0, 0)
#define BLUE RGB(0x0B, 0x4F, 0x8A)
#define YELLOW RGB(0xFF, 0xC8, 0x1E)
#define RED RGB(0xB8, 0x14, 0x1A)
#define RED_LIP RGB(0x7C, 0x0B, 0x10)
#define SOFT RGB(0x42, 0x52, 0x5C)    /* 종이 위 보조 글 */
#define PALE RGB(0xC9, 0xD5, 0xDC)    /* 잉크 위 보조 글 */
#define RULE RGB(0xB4, 0xC0, 0xC7)

enum { F_TITLE, F_WHY, F_HEAD, F_STEP, F_SUB, F_STOP, F_HOLD, F_DONT, F_SMALL, F_NUM, F_BTN, F_COUNT };
static const struct { short px, bold; } FONT[F_COUNT] = {
  { 30, 1 }, { 17, 0 }, { 18, 1 }, { 23, 1 }, { 16, 0 }, { 38, 1 }, { 25, 1 }, { 18, 1 }, { 14, 0 }, { 21, 1 }, { 15, 1 }
};
enum { SH_DISC, SH_BAN, SH_WARN };

typedef struct { const rg_ui_canvas *v; HDC dc; HFONT f[F_COUNT]; int lh[F_COUNT], pad[F_COUNT]; } ctx;

static wchar_t face[LF_FACESIZE];

/* 글꼴 파일이 있는지로 고른다(이름은 윈도 언어마다 달라 레지스트리로는 알기 어렵다) */
void rg_ui_font_init(void) {
  static const struct { const wchar_t *file, *face; } PICK[] = { { L"\\Fonts\\malgun.ttf", L"Malgun Gothic" }, { L"\\Fonts\\gulim.ttc", L"Gulim" } };
  wchar_t path[MAX_PATH + 24];
  NONCLIENTMETRICSW m;
  UINT n = GetWindowsDirectoryW(path, MAX_PATH);
  for (int i = 0; i < 2 && n > 0 && n < MAX_PATH; i++) {
    lstrcpynW(path + n, PICK[i].file, 24);
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) { lstrcpynW(face, PICK[i].face, LF_FACESIZE); return; }
  }
  m.cbSize = sizeof m;
  if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof m, &m, 0)) lstrcpynW(face, m.lfMessageFont.lfFaceName, LF_FACESIZE);
}

static int S(const ctx *c, int v) { return MulDiv(v, c->v->scale, 100); }
static int imax(int a, int b) { return a > b ? a : b; }

static void use(ctx *c, int f) {
  if (!c->f[f]) {
    LOGFONTW lf;
    TEXTMETRICW tm;
    memset(&lf, 0, sizeof lf);
    lf.lfHeight = -S(c, FONT[f].px);
    lf.lfWeight = FONT[f].bold ? FW_BOLD : FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    c->f[f] = CreateFontIndirectW(&lf);
    SelectObject(c->dc, c->f[f]);
    GetTextMetricsW(c->dc, &tm);
    /* 굴림처럼 줄 간격이 좁은 글꼴도 글자 크기의 1.3배는 띄운다 */
    c->lh[f] = imax(tm.tmHeight, -lf.lfHeight * 13 / 10);
    c->pad[f] = (c->lh[f] - tm.tmHeight) / 2;
  } else SelectObject(c->dc, c->f[f]);
}

static int width(ctx *c, int f, const wchar_t *s, int n) {
  SIZE z = { 0, 0 };
  use(c, f);
  GetTextExtentPoint32W(c->dc, s, n, &z);
  return z.cx;
}

/* 한 줄에 들어가는 글자 수. 한글도 낱말 사이에서만 나누고, 낱말 하나가 줄보다 길 때만 글자에서 나눈다 */
static int line_len(ctx *c, int f, const wchar_t *s, int n, int w) {
  int best = 0, j = 0;
  while (j < n) {
    while (j < n && s[j] == L' ') j++;
    while (j < n && s[j] != L' ') j++;
    if (width(c, f, s, j) > w) break;
    best = j;
  }
  if (best == 0) for (best = 1; best < n && width(c, f, s, best + 1) <= w; best++) { }
  return best;
}

/* 줄을 나누어 쓰고 높이를 돌려준다 */
static int text(ctx *c, int x, int y, int w, int f, COLORREF col, const wchar_t *s, int n, int center) {
  int top = y;
  if (n < 0) n = lstrlenW(s);
  while (n > 0) {
    int k = line_len(c, f, s, n, w);
    if (c->v->draw) {
      SetTextColor(c->dc, col);
      TextOutW(c->dc, center ? x + (w - width(c, f, s, k)) / 2 : x, y + c->pad[f], s, k);
    }
    y += c->lh[f];
    s += k; n -= k;
    while (n > 0 && *s == L' ') { s++; n--; }
  }
  return y - top;
}

/* 쓰지 않고 높이만 잰다 */
static int tall(ctx *c, int w, int f, const wchar_t *s) {
  const rg_ui_canvas *cv = c->v;
  rg_ui_canvas q = *cv;
  int h;
  q.draw = 0;
  c->v = &q;
  h = text(c, 0, 0, w, f, 0, s, -1, 0);
  c->v = cv;
  return h;
}

/* 한 줄에 쓰고 넘치면 줄임표 */
static int text1(ctx *c, int x, int y, int w, int f, COLORREF col, const wchar_t *s) {
  use(c, f);
  if (c->v->draw) {
    RECT r = { x, y, x + w, y + c->lh[f] };
    SetTextColor(c->dc, col);
    DrawTextW(c->dc, s, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
  }
  return c->lh[f];
}

static void fill(const ctx *c, int x, int y, int w, int h, COLORREF col) {
  RECT r = { x, y, x + w, y + h };
  HBRUSH b;
  if (!c->v->draw || w <= 0 || h <= 0) return;
  b = CreateSolidBrush(col);
  FillRect(c->dc, &r, b);
  DeleteObject(b);
}

/* 0 바탕, 1 모양, 2 안쪽 표시. 좌표는 0..1023 */
static int shape_at(int kind, int u, int v) {
  int x = u - 512, y = v - 512, r2 = x * x + y * y;
  if (kind == SH_WARN) {
    int d = x < 0 ? -x : x;
    if (v > 960 || v < 60 || d * 900 > (v - 60) * 512) return 0;
    return (d <= 50 && v >= 370 && v <= 690) || x * x + (v - 810) * (v - 810) <= 58 * 58 ? 2 : 1;
  }
  if (r2 > 512 * 512) return 0;
  if (kind == SH_DISC) return 1;
  return r2 >= 400 * 400 || (u - v <= 78 && v - u <= 78) ? 1 : 2;
}

/* GDI 의 원은 계단이 져서 점마다 4×4 로 셈해 직접 그린다 */
static void shape(const ctx *c, int kind, int x, int y, int d, COLORREF bg, COLORREF fg, COLORREF mark) {
  COLORREF col[3];
  BITMAPINFO bi;
  uint32_t *px;
  if (!c->v->draw || d <= 0) return;
  px = HeapAlloc(GetProcessHeap(), 0, (SIZE_T)d * (SIZE_T)d * 4);
  if (!px) return;
  col[0] = bg; col[1] = fg; col[2] = mark;
  for (int j = 0; j < d; j++) for (int i = 0; i < d; i++) {
    int n[3] = { 0, 0, 0 }, ch[3];
    for (int k = 0; k < 16; k++) n[shape_at(kind, ((i * 8 + (k & 3) * 2 + 1) * 128) / d, ((j * 8 + (k >> 2) * 2 + 1) * 128) / d)]++;
    for (int b = 0; b < 3; b++) ch[b] = (n[0] * (int)(col[0] >> (8 * b) & 255) + n[1] * (int)(col[1] >> (8 * b) & 255) + n[2] * (int)(col[2] >> (8 * b) & 255)) / 16;
    px[j * d + i] = (uint32_t)(ch[0] << 16 | ch[1] << 8 | ch[2]);
  }
  memset(&bi, 0, sizeof bi);
  bi.bmiHeader.biSize = sizeof bi.bmiHeader;
  bi.bmiHeader.biWidth = d;
  bi.bmiHeader.biHeight = -d;
  bi.bmiHeader.biPlanes = 1;
  bi.bmiHeader.biBitCount = 32;
  StretchDIBits(c->dc, x, y, d, d, 0, 0, d, d, px, &bi, DIB_RGB_COLORS, SRCCOPY);
  HeapFree(GetProcessHeap(), 0, px);
}

static void round_box2(const ctx *c, RECT b, int r, COLORREF bg, COLORREF bg_low, COLORREF fg) {
  int w = b.right - b.left, h = b.bottom - b.top;
  shape(c, SH_DISC, b.left, b.top, 2 * r, bg, fg, fg);
  shape(c, SH_DISC, b.right - 2 * r, b.top, 2 * r, bg, fg, fg);
  shape(c, SH_DISC, b.left, b.bottom - 2 * r, 2 * r, bg_low, fg, fg);
  shape(c, SH_DISC, b.right - 2 * r, b.bottom - 2 * r, 2 * r, bg_low, fg, fg);
  fill(c, b.left + r, b.top, w - 2 * r, h, fg);
  fill(c, b.left, b.top + r, w, h - 2 * r, fg);
}

static void round_box(const ctx *c, RECT b, int r, COLORREF bg, COLORREF fg) { round_box2(c, b, r, bg, bg, fg); }

static RECT box(int x, int y, int w, int h) { RECT r = { x, y, x + w, y + h }; return r; }
static RECT inset(RECT r, int d) { InflateRect(&r, -d, -d); return r; }

/* 상자 가운데에 쓴다. 여러 줄이면 줄 수가 같은 가장 좁은 폭을 찾아 끝 줄에 한 낱말만 남지 않게 한다 */
static void label(ctx *c, RECT b, int f, COLORREF col, const wchar_t *s) {
  int all = b.right - b.left, w = all, h = tall(c, w, f, s), step = imax(1, all / 40);
  if (h > c->lh[f]) while (w > all / 2 && tall(c, w - step, f, s) == h) w -= step;
  text(c, b.left + (all - w) / 2, b.top + (b.bottom - b.top - h) / 2, w, f, col, s, -1, 1);
}

/* 보통 단추. 초점은 굵은 안쪽 테로 보인다 */
static void button(ctx *c, RECT b, int id, const wchar_t *s, COLORREF bg, COLORREF face_col, rg_ui_rects *r) {
  int on = c->v->focus == id;
  r->hit[id] = b;
  round_box(c, b, S(c, 4), bg, INK);
  round_box(c, inset(b, imax(1, S(c, 1))), S(c, 4), INK, c->v->down == id ? RULE : face_col);
  if (on) {
    round_box(c, inset(b, S(c, 4)), S(c, 3), face_col, BLUE);
    round_box(c, inset(b, S(c, 4) + imax(2, S(c, 2))), S(c, 2), BLUE, face_col);
  }
  label(c, b, F_BTN, INK, s);
}

/* 비상 정지 단추. 누른 뒤에는 그 자리에 전원 단추 안내를 크게 보인다 */
static void stop_plate(ctx *c, RECT b, const rg_ui_view *v, rg_ui_rects *r) {
  int down = c->v->down == HIT_STOP, lip = S(c, 6);
  RECT k = inset(b, S(c, 10)), top;
  round_box(c, b, S(c, 10), PAPER, YELLOW);
  if (v->pressed) {
    label(c, inset(b, S(c, 12)), F_HOLD, INK, rg_str(RGS_HOLD_POWER, v->lang_en));
    return;
  }
  r->hit[HIT_STOP] = b;
  if (c->v->focus == HIT_STOP) {
    round_box(c, inset(b, S(c, 3)), S(c, 10), YELLOW, INK);
    round_box(c, inset(b, S(c, 6)), S(c, 9), INK, YELLOW);
  }
  top = k;
  if (down) top.top += lip; /* 누르면 두께가 사라지고 내려앉는다 */
  else { round_box(c, k, S(c, 7), YELLOW, RED_LIP); top.bottom -= lip; }
  round_box2(c, top, S(c, 7), YELLOW, down ? YELLOW : RED_LIP, RED);
  label(c, top, v->sure ? F_HOLD : F_STOP, WHITE, rg_str(v->sure ? RGS_BTN_STOP_AGAIN : RGS_BTN_STOP, v->lang_en));
}

/* "[지금 멈추기]를 누르세요. 안 되면 …" 의 첫 문장 길이 */
static int first_sentence(const wchar_t *s) {
  int n = 0;
  while (s[n] && !(s[n] == L'.' && s[n + 1] == L' ')) n++;
  return s[n] ? n + 1 : n;
}

/* 한 줄에 안 들어가면 연락처를 ": " 뒤에서 통째로 다음 줄에 놓는 자리. 0 이면 나누지 않음 */
static int contact_at(ctx *c, int w, const wchar_t *s) {
  int n = lstrlenW(s), i = 0;
  if (width(c, F_STEP, s, n) <= w) return 0;
  while (i < n && !(s[i] == L':' && s[i + 1] == L' ')) i++;
  return i < n ? i + 1 : 0;
}

static int steps(ctx *c, int x, int y, int w, int gap, int plate, const rg_ui_view *v, rg_ui_rects *r) {
  const wchar_t *s[3];
  int top = y, d = S(c, 36), tx = x + d + S(c, 14), tw = w - d - S(c, 14), stop = v->stop ? (v->unplug_first ? 1 : 0) : -1;
  s[0] = s[1] = rg_str(RGS_STEP_UNPLUG, v->lang_en);
  s[2] = v->call;
  if (stop >= 0) s[stop] = rg_str(RGS_STEP_STOP, v->lang_en);
  else if (v->ask == ASK_LOCK) s[0] = rg_str(RGS_STEP_KEEP_ON, v->lang_en);
  else { s[1] = v->call; s[2] = rg_str(RGS_STEP_HANDS_OFF, v->lang_en); }
  for (int i = 0; i < 3; i++) {
    wchar_t num = (wchar_t)(L'1' + i);
    int n = i == stop ? first_sentence(s[i]) : lstrlenW(s[i]), h, off, at = s[i] == v->call ? contact_at(c, tw, s[i]) : 0;
    use(c, F_STEP); use(c, F_NUM);
    off = (d - c->lh[F_STEP]) / 2;
    shape(c, SH_DISC, x, y, d, PAPER, BLUE, BLUE);
    text(c, x, y + (d - c->lh[F_NUM]) / 2, d, F_NUM, WHITE, &num, 1, 1);
    h = off + text(c, tx, y + off, tw, F_STEP, INK, s[i], at ? at : n, 0);
    if (at) h += text(c, tx, y + h, tw, F_STEP, INK, s[i] + at + 1, -1, 0);
    y += imax(h, d);
    if (i == stop) {
      y += S(c, 6);
      stop_plate(c, box(tx, y, tw, plate), v, r);
      y += plate + S(c, 6);
      while (s[i][n] == L' ') n++;
      if (!v->pressed) y += text(c, tx, y, tw, F_SUB, INK, s[i] + n, -1, 0);
    }
    if (i < 2) y += gap;
  }
  return y - top;
}

static int qr_size(const ctx *c, const rg_ui_view *v) {
  int n = qrcodegen_getSize(v->qr) + 8;
  return n * imax(3, S(c, 236) / n);
}
static void qr_card(const ctx *c, int x, int y, const rg_ui_view *v) {
  int n = qrcodegen_getSize(v->qr), m = qr_size(c, v) / (n + 8);
  fill(c, x, y, (n + 8) * m, (n + 8) * m, WHITE);
  if (!c->v->draw) return;
  for (int j = 0; j < n; j++) for (int i = 0, k; i < n; i = k + 1) {
    for (k = i; k < n && qrcodegen_getModule(v->qr, k, j); k++) { }
    fill(c, x + (i + 4) * m, y + (j + 4) * m, (k - i) * m, m, BLACK);
  }
}

static int full(ctx *c, const rg_ui_view *v, rg_ui_rects *r) {
  const rg_ui_canvas *cv = c->v;
  int en = v->lang_en, m = S(c, 28), w = cv->w - 2 * m, y, ico, tw, h, fy, foot, hw, qr = qr_size(c, v), lx, lw, need, spare, plate, gap, side, sy, ay;
  const wchar_t *app = rg_str(RGS_APP_NAME, en), *title = rg_str(v->level >= 3 ? RGS_L3_TITLE : RGS_L2_TITLE, en), *hide = rg_str(RGS_BTN_HIDE, en);

  /* 제목 띠 */
  use(c, F_TITLE);
  ico = c->lh[F_TITLE];
  tw = w - ico - S(c, 12) - width(c, F_SMALL, app, lstrlenW(app)) - S(c, 16);
  h = tall(c, tw, F_TITLE, title);
  y = S(c, 14) + h;
  if (v->why[0]) y += S(c, 4) + tall(c, w, F_WHY, v->why);
  ay = y + S(c, 6);
  if (v->autostop[0]) y = ay + tall(c, w, F_HEAD, v->autostop); /* 자동 멈춤은 노란 글로 눈에 띄게 */
  y += S(c, 14);
  r->band = box(0, 0, cv->w, y + (v->level >= 3 ? S(c, 8) : 0));
  fill(c, 0, 0, cv->w, y, INK);
  if (v->level >= 3) fill(c, 0, y, cv->w, S(c, 8), YELLOW);
  shape(c, SH_WARN, m, S(c, 14), ico, INK, YELLOW, INK);
  text(c, m + ico + S(c, 12), S(c, 14), tw, F_TITLE, WHITE, title, -1, 0);
  text1(c, cv->w - m - width(c, F_SMALL, app, lstrlenW(app)), S(c, 14), width(c, F_SMALL, app, lstrlenW(app)), F_SMALL, PALE, app);
  if (v->why[0]) text(c, m, S(c, 18) + h, w, F_WHY, WHITE, v->why, -1, 0);
  if (v->autostop[0]) text(c, m, ay, w, F_HEAD, YELLOW, v->autostop, -1, 0);

  /* 아래 띠: 하지 말 일, 시각 · 사내망 · 의심 프로그램, 작게 보기 */
  use(c, F_DONT); use(c, F_SMALL); use(c, F_BTN);
  hw = width(c, F_BTN, hide, lstrlenW(hide)) + S(c, 36);
  lx = m + c->lh[F_DONT] + S(c, 10);
  h = tall(c, cv->w - m - lx, F_DONT, rg_str(v->ask == ASK_LOCK ? RGS_DONT_LOCK : RGS_DONT, en));
  foot = S(c, 10) + h + S(c, 6) + imax(2 * c->lh[F_SMALL], S(c, 36)) + S(c, 12);
  fy = cv->h - foot;
  r->foot = box(0, fy, cv->w, foot);
  fill(c, 0, fy, cv->w, foot, WHITE);
  fill(c, 0, fy, cv->w, imax(1, S(c, 1)), RULE);
  fy += S(c, 10);
  shape(c, SH_BAN, m, fy, c->lh[F_DONT], WHITE, RED, WHITE);
  text(c, lx, fy, cv->w - m - lx, F_DONT, INK, rg_str(v->ask == ASK_LOCK ? RGS_DONT_LOCK : RGS_DONT, en), -1, 0);
  fy += h + S(c, 6);
  button(c, box(cv->w - m - hw, cv->h - S(c, 12) - S(c, 36), hw, S(c, 36)), HIT_HIDE, hide, WHITE, WHITE, r);
  h = width(c, F_SMALL, v->when, lstrlenW(v->when)) + S(c, 24);
  text1(c, m, fy, h, F_SMALL, SOFT, v->when);
  text1(c, m + h, fy, w - hw - S(c, 16) - h, F_SMALL, SOFT, rg_str(v->lan, en));
  text1(c, m, fy + c->lh[F_SMALL], w - hw - S(c, 16), F_SMALL, SOFT, v->suspect);

  /* 가운데: 왼쪽 순서, 오른쪽 QR */
  lw = w - qr - S(c, 28);
  y = r->band.bottom + S(c, 14);
  side = qr + S(c, 8) + tall(c, qr, F_SMALL, rg_str(RGS_QR_HINT, en));
  use(c, F_HEAD);
  plate = S(c, 84);
  h = c->lh[F_HEAD] + S(c, 10);
  if (v->stop && v->pressed) plate = imax(plate, tall(c, lw - S(c, 74), F_HOLD, rg_str(RGS_HOLD_POWER, en)) + S(c, 24));
  if (v->stop && v->sure) plate = imax(plate, tall(c, lw - S(c, 74), F_HOLD, rg_str(RGS_BTN_STOP_AGAIN, en)) + S(c, 36));
  {
    rg_ui_canvas q = *cv;
    q.draw = 0;
    c->v = &q;
    need = h + steps(c, m, 0, lw, S(c, 12), plate, v, r);
    c->v = cv;
  }
  spare = r->foot.top - S(c, 14) - y - need;
  gap = S(c, 12);
  if (spare > 0) {
    int extra = v->stop ? (spare * 4 / 10 < S(c, 36) ? spare * 4 / 10 : S(c, 36)) : 0;
    plate += extra;
    int most = S(c, v->stop ? 40 : 64);
    gap += (spare - extra) / 3 < most ? (spare - extra) / 3 : most;
  }
  text(c, m, y, lw, F_HEAD, BLUE, rg_str(RGS_DO_NOW, en), -1, 0);
  h = steps(c, m, y + h, lw, gap, plate, v, r) + h;
  r->body = box(m, y, lw, h);
  sy = y;
  r->side = box(cv->w - m - qr, sy, qr, side);
  qr_card(c, r->side.left, sy, v);
  text(c, r->side.left, sy + qr + S(c, 8), qr, F_SMALL, INK, rg_str(RGS_QR_HINT, en), -1, 0);
  return spare >= 0 && r->side.bottom + S(c, 8) <= r->foot.top && tw > 0;
}

static int ask(ctx *c, int mode, const rg_ui_view *v, rg_ui_rects *r) {
  static const short TITLE[3] = { RGS_L1_TITLE, RGS_L1_TITLE_CMD, RGS_L1_TITLE_LOCK }, ASK[3] = { RGS_L1_ASK, RGS_L1_ASK_CMD, RGS_L1_ASK_LOCK };
  const wchar_t *body;
  int en = v->lang_en, m = S(c, 18), w = c->v->w - 2 * m, y = m, d, bh = S(c, 38);
  use(c, F_HEAD);
  d = c->lh[F_HEAD];
  shape(c, SH_WARN, m, y, d, PAPER, YELLOW, INK);
  y += text(c, m + d + S(c, 10), y, w - d - S(c, 10), F_HEAD, INK, rg_str(TITLE[v->ask], en), -1, 0) + S(c, 10);
  body = rg_str(mode == VIEW_ASK ? ASK[v->ask] : v->ask == ASK_LOCK ? RGS_L1_AFTER_LOCK : RGS_L1_AFTER_NO, en);
  y += text(c, m, y, w, F_SUB, INK, body, -1, 0);
  if (mode == VIEW_AFTER && v->ask == ASK_LOCK) y += S(c, 10) + text(c, m, y + S(c, 10), w, F_HEAD, INK, v->call, -1, 0);
  if (mode == VIEW_ASK) {
    y += S(c, 14);
    button(c, box(m, y, w, bh), HIT_YES, rg_str(RGS_L1_YES, en), PAPER, WHITE, r);
    y += bh + S(c, 8);
    button(c, box(m, y, w, bh), HIT_NO, rg_str(RGS_L1_NO, en), PAPER, WHITE, r);
    y += bh;
  }
  return y + m;
}

static int strip(ctx *c, const rg_ui_view *v, rg_ui_rects *r) {
  const wchar_t *t = rg_str(v->level >= 3 ? RGS_L3_TITLE : RGS_L2_TITLE, v->lang_en), *b = rg_str(RGS_BTN_SHOW, v->lang_en);
  int m = S(c, 14), x = m, d, w, h = c->v->h;
  use(c, F_HEAD);
  d = c->lh[F_HEAD];
  if (v->level >= 3) fill(c, 0, 0, c->v->w, S(c, 5), YELLOW);
  shape(c, SH_WARN, x, (h - d) / 2, d, INK, YELLOW, INK);
  x += d + S(c, 10);
  w = width(c, F_HEAD, t, lstrlenW(t));
  text(c, x, (h - d) / 2, w, F_HEAD, WHITE, t, -1, 0);
  x += w + S(c, 18);
  w = width(c, F_BTN, b, lstrlenW(b)) + S(c, 32);
  button(c, box(x, (h - S(c, 36)) / 2, w, S(c, 36)), HIT_SHOW, b, INK, WHITE, r);
  if (v->quiet) {
    x += w + S(c, 10);
    b = rg_str(RGS_BTN_CLOSE, v->lang_en);
    w = width(c, F_BTN, b, lstrlenW(b)) + S(c, 32);
    button(c, box(x, (h - S(c, 36)) / 2, w, S(c, 36)), HIT_CLOSE, b, INK, WHITE, r);
  }
  return x + w + m;
}

int rg_ui_render(const rg_ui_canvas *cv, int mode, const rg_ui_view *v, rg_ui_rects *r, SIZE *need) {
  ctx c;
  HGDIOBJ old;
  int ok = 1;
  memset(&c, 0, sizeof c);
  memset(r, 0, sizeof *r);
  c.v = cv; c.dc = cv->dc;
  need->cx = cv->w; need->cy = cv->h;
  old = GetStockObject(SYSTEM_FONT);
  SetBkMode(c.dc, TRANSPARENT);
  fill(&c, 0, 0, cv->w, cv->h, mode == VIEW_STRIP ? INK : PAPER);
  if (mode == VIEW_FULL) ok = full(&c, v, r);
  else if (mode == VIEW_STRIP) need->cx = strip(&c, v, r);
  else need->cy = ask(&c, mode, v, r);
  SelectObject(c.dc, old);
  for (int i = 0; i < F_COUNT; i++) if (c.f[i]) DeleteObject(c.f[i]);
  return ok;
}

int rg_ui_fit(HDC dc, int w, int h, const rg_ui_view *v, int limit) {
  rg_ui_canvas cv = { dc, w, h, 0, 0, 0, 0 };
  rg_ui_rects r;
  SIZE z;
  int lo = 50, hi = MulDiv(w, 100, 800) < MulDiv(h, 100, 600) ? MulDiv(w, 100, 800) : MulDiv(h, 100, 600);
  if (hi > limit) hi = limit;
  cv.scale = hi;
  if (hi <= lo || rg_ui_render(&cv, VIEW_FULL, v, &r, &z)) return hi;
  while (hi - lo > 1) {
    cv.scale = (lo + hi) / 2;
    if (rg_ui_render(&cv, VIEW_FULL, v, &r, &z)) lo = cv.scale; else hi = cv.scale;
  }
  return lo;
}
