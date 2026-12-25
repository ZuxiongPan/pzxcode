include config.mk

TARGET := armd
TARGET_ASAN := armd_asan
TARGET_TSAN := armd_tsan

# sendcmd only rely on following objects
SENDCMD_OBJS := debug/sendcmd.o lib/cJSON.o

ifeq ($(CONFIG_DAEMON_ASAN),y)
DAEMON_BUILD := $(TARGET_ASAN)
ASAN_OBJS := $(foreach obj,$(OBJS-y),$(dir $(obj))asan_$(notdir $(obj)))
DEPS := $(sort $(ASAN_OBJS:.o=.d))
CLEAN_OBJS := $(ASAN_OBJS)
else ifeq ($(CONFIG_DAEMON_TSAN),y)
DAEMON_BUILD := $(TARGET_TSAN)
TSAN_OBJS := $(foreach obj,$(OBJS-y),$(dir $(obj))tsan_$(notdir $(obj)))
DEPS := $(sort $(TSAN_OBJS:.o=.d))
CLEAN_OBJS := $(TSAN_OBJS)
else
DAEMON_BUILD := $(TARGET)
DEPS := $(sort $(OBJS-y:.o=.d))
CLEAN_OBJS := $(OBJS-y)
endif

DEPS += $(SENDCMD_OBJS:.o=.d)

CFLAGS += -I$(DAEMON_DIR)/include -I$(DAEMON_DIR) -I$(CODE_DIR)/include
CFLAGS += -MMD -MP #-DDEBUG
LDFLAGS += -lpthread
SAN_CFLAGS := -g -O1 -fno-omit-frame-pointer

all: $(DAEMON_BUILD) sendcmd

$(TARGET): $(OBJS-y)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	$(CROSS_COMPILER_PREFIX)strip $@

$(TARGET_ASAN): $(ASAN_OBJS)
	$(CC) $(CFLAGS) $(SAN_CFLAGS) -fsanitize=address -o $@ $^ $(LDFLAGS) -lm

$(TARGET_TSAN): $(TSAN_OBJS)
	$(CC) $(CFLAGS) $(SAN_CFLAGS) -fsanitize=thread -o $@ $^ $(LDFLAGS) -lm

define compile_rules
$(1): $(1:.o=.c)
	$$(CC) $$(CFLAGS) -c $$< -o $$@
$(dir $(1))asan_$(notdir $(1)): $(1:.o=.c)
	$$(CC) $$(CFLAGS) $$(SAN_CFLAGS) -fsanitize=address -c $$< -o $$@
$(dir $(1))tsan_$(notdir $(1)): $(1:.o=.c)
	$$(CC) $$(CFLAGS) $$(SAN_CFLAGS) -fsanitize=thread -c $$< -o $$@
endef
$(foreach obj,$(OBJS-y),$(eval $(call compile_rules,$(obj))))

sendcmd: $(SENDCMD_OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

install: $(DAEMON_BUILD) sendcmd
	cp -f $(DAEMON_BUILD) $(ROOT_DIR)/usr/bin/$(TARGET)
	cp -f sendcmd $(ROOT_DIR)/usr/bin/

	@for f in $$(find . -name '*.c' | sed 's|^\./||' | sort); do \
		o=$${f%.c}.o; \
		case " $(OBJS-y) $(SENDCMD_OBJS) " in \
			*" $$o "*) ;; \
			*) echo "unregistered file: [$$f]" ;; \
		esac; \
	done

clean:
	rm -f $(TARGET) $(TARGET_ASAN) $(TARGET_TSAN) sendcmd \
		$(CLEAN_OBJS) $(SENDCMD_OBJS) $(DEPS)

-include $(DEPS) $(ASAN_OBJS:.o=.d) $(TSAN_OBJS:.o=.d)

.PHONY: all install clean
