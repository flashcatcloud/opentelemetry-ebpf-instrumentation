// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#include <common/exception_emit.h>

#include "iter_tcp.c"
#include "java_tls.c"
#include "jvm.c"
#include "k_tracer.c"
#include "ibmmq.c"
#include "libssl.c"
#include "nginx.c"
#include "nodejs.c"
#include "oci.c"
#include "python.c"
#include "python_exception.c"
#include "protocol_handler.c"
#include "ruby.c"
#include "rust.c"
#include "tuxedo.c"
#include "python_runtime.c"

char __license[] SEC("license") = "Dual MIT/GPL";
