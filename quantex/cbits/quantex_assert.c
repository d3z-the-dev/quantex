#include <assert.h>

#include "mlkem_native_all.h"
#include "mldsa_native_all.h"

static_assert(MLKEM512_PUBLICKEYBYTES == 800, "mlkem512 pk");
static_assert(MLKEM512_SECRETKEYBYTES == 1632, "mlkem512 sk");
static_assert(MLKEM512_CIPHERTEXTBYTES == 768, "mlkem512 ct");
static_assert(MLKEM512_BYTES == 32, "mlkem512 ss");

static_assert(MLKEM768_PUBLICKEYBYTES == 1184, "mlkem768 pk");
static_assert(MLKEM768_SECRETKEYBYTES == 2400, "mlkem768 sk");
static_assert(MLKEM768_CIPHERTEXTBYTES == 1088, "mlkem768 ct");
static_assert(MLKEM768_BYTES == 32, "mlkem768 ss");

static_assert(MLKEM1024_PUBLICKEYBYTES == 1568, "mlkem1024 pk");
static_assert(MLKEM1024_SECRETKEYBYTES == 3168, "mlkem1024 sk");
static_assert(MLKEM1024_CIPHERTEXTBYTES == 1568, "mlkem1024 ct");
static_assert(MLKEM1024_BYTES == 32, "mlkem1024 ss");

static_assert(MLDSA44_PUBLICKEYBYTES == 1312, "mldsa44 pk");
static_assert(MLDSA44_SECRETKEYBYTES == 2560, "mldsa44 sk");
static_assert(MLDSA44_BYTES == 2420, "mldsa44 sig");

static_assert(MLDSA65_PUBLICKEYBYTES == 1952, "mldsa65 pk");
static_assert(MLDSA65_SECRETKEYBYTES == 4032, "mldsa65 sk");
static_assert(MLDSA65_BYTES == 3309, "mldsa65 sig");

static_assert(MLDSA87_PUBLICKEYBYTES == 2592, "mldsa87 pk");
static_assert(MLDSA87_SECRETKEYBYTES == 4896, "mldsa87 sk");
static_assert(MLDSA87_BYTES == 4627, "mldsa87 sig");

static_assert(MLDSA_CRHBYTES == 64, "mldsa mu");
static_assert(MLDSA_TRBYTES == 64, "mldsa tr");
static_assert(MLD_ERR_INVALID_SIGNATURE == -6, "mldsa verify failure status");
