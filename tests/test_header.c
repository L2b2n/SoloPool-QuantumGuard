/* Ensures the public C API header is valid C11. */
#include <sqg/sqg.h>
int main(void) { return (SQG_ALGORITHM_VERSION == 1u && SQG_OK == 0) ? 0 : 1; }
