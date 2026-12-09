#!/bin/bash
cd "$(dirname "$0")/.." && . gates/lib/c.sh || exit 1
rg_cgate event core/event/rg_event.c core/event/test_rg_event.c core/event || exit 1
rg_cforbid core/event/rg_event.c core/event/rg_event.h && bash tools/lsp-check.sh core/event
