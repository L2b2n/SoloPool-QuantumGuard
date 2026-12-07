// Ensures the public C API header is valid C++20 and has C linkage.
#include <sqg/sqg.h>
static_assert(SQG_PARAMS_L1 == 0x01 && SQG_PARAMS_L1C == 0x02);
int main() { return SQG_ERR_INTERNAL == -100 ? 0 : 1; }
