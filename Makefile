# appmon-devsecops Makefile  (GNU make >= 3.82)
.RECIPEPREFIX = >

CC      ?= cc
BUILD   := build
INC     := sdk/include
WARN    := -Wall -Wextra -Wpedantic -Wshadow
HARDEN  := -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
CFLAGS  ?= -O2
override CFLAGS += -std=c11 $(WARN) $(HARDEN) -I$(INC)

ifeq ($(OS),Windows_NT)
  LIB       := $(BUILD)/appmon.dll
  EXE       := .exe
  PIC       :=
  LIB_LINK  := -shared -Wl,--out-implib,$(BUILD)/libappmon.dll.a
  LIB_LIBS  := -lpsapi
  APP_LINK  := $(LIB)
  RUNENV    :=
else
  LIB       := $(BUILD)/libappmon.so
  EXE       :=
  PIC       := -fPIC
  LIB_LINK  := -shared -pthread -Wl,-z,relro,-z,now
  LIB_LIBS  := -lm
  APP_LINK  := -L$(BUILD) -lappmon -Wl,-rpath,'$$ORIGIN'
  RUNENV    := LD_LIBRARY_PATH=$(BUILD)
endif

EXAMPLE := $(BUILD)/example_app$(EXE)
LEAKY   := $(BUILD)/leaky_target$(EXE)

.PHONY: all lib example leaky test analyze clean

all: lib example leaky

lib: $(LIB)
example: $(EXAMPLE)
leaky: $(LEAKY)

$(BUILD):
> mkdir -p $@

$(LIB): sdk/src/appmon.c $(INC)/appmon.h | $(BUILD)
> $(CC) $(CFLAGS) $(PIC) -DAPPMON_BUILD -fvisibility=hidden $(LIB_LINK) $< -o $@ $(LIB_LIBS)

$(EXAMPLE): sdk/examples/example_app.c $(LIB) | $(BUILD)
> $(CC) $(CFLAGS) $< -o $@ $(APP_LINK)

$(LEAKY): targets/leaky_target.c | $(BUILD)
> $(CC) $(CFLAGS) $< -o $@

# SDK smoke test: the example injects a leak into itself and must detect it.
test: lib example
> $(RUNENV) ./$(EXAMPLE) --self --samples 40 --interval-ms 100 --expect-anomaly

analyze:
> cppcheck --enable=warning,style,performance,portability --inline-suppr \
>   --error-exitcode=1 --suppress=missingIncludeSystem -I$(INC) sdk targets

clean:
> rm -rf $(BUILD)
