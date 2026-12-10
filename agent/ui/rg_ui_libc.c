/* qrcodegen 이 부르지만 crt0 에 없는 두 함수 */
#include <stdlib.h>
int abs(int v) { return v < 0 ? -v : v; }
long labs(long v) { return v < 0 ? -v : v; }
