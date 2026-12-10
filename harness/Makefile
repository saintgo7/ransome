CORE ?= stub
BUILD ?= build
CC ?= cc
CFLAGS ?= -O2
override CFLAGS += -std=c99 -D_GNU_SOURCE -Wall -Wextra -Wpedantic

ROOT := $(abspath $(CURDIR)/..)
INC := -I$(ROOT)/core/event -I$(ROOT)/core/base -I$(ROOT)/core/$(CORE)
CORE_SRC := $(sort $(wildcard $(ROOT)/core/event/rg_*.c) \
                   $(wildcard $(ROOT)/core/base/rg_*.c) \
                   $(wildcard $(ROOT)/core/$(CORE)/rg_*.c))
BINS := $(BUILD)/rgreplay $(BUILD)/rgfeat $(BUILD)/rgrec

.PHONY: all clean
all: $(BINS)

$(BUILD):
	mkdir -p $(BUILD)

# 어느 코어로 만들었는지 남긴다. CORE 를 바꾸면 다시 만든다
$(BUILD)/core-$(CORE): | $(BUILD)
	rm -f $(BUILD)/core-*
	touch $@

$(BUILD)/rgreplay: rgreplay.c common.c common.h $(CORE_SRC) $(BUILD)/core-$(CORE) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) rgreplay.c common.c $(CORE_SRC) -o $@

$(BUILD)/rgfeat: rgfeat.c common.c common.h $(CORE_SRC) $(BUILD)/core-$(CORE) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) rgfeat.c common.c $(CORE_SRC) -o $@

$(BUILD)/rgrec: rgrec.c $(CORE_SRC) $(BUILD)/core-$(CORE) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) rgrec.c $(CORE_SRC) -o $@

clean:
	rm -f $(BINS)
