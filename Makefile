TCC ?= tcc
.DEFAULT_GOAL := build
CC ?= cc
CFLAGS = -std=c99 -Wall -Werror -Isrc
CLANG_FLAGS = -std=c99 -Wall -Wextra -Wswitch-enum -Werror -fsyntax-only -Isrc
FRONT = src/front/base.c src/front/u256.c src/front/lexer.c src/front/parser.c src/front/front.c src/front/contract.c src/front/eval.c src/front/check.c src/front/program.c
HEADERS = $(wildcard src/front/*.h)
DB = src/db/db.c src/db/tree.c src/db/store.c src/db/query.c src/keccak.c
DBFLAGS = -Ibuild -Ibuild/sqlite
AGENT_SRC = src/fmt.c src/check_json.c src/mcp.c src/mcp_proto.c src/json.c
AGENT_HEADERS = src/agent.h src/mcp_proto.h src/json.h
SRC = src/main.c $(AGENT_SRC) $(FRONT) $(DB) build/kernel.c
CHECKER_INPUTS = $(FRONT) $(HEADERS) $(DB) src/db/store.h src/keccak.h src/main.c $(AGENT_SRC) $(AGENT_HEADERS) domain/kernel.lang Makefile

build/checker.h: $(CHECKER_INPUTS) gen/embed.c
	mkdir -p build
	shasum -a 256 $(CHECKER_INPUTS) > build/checker.inputs
	$(TCC) -run gen/embed.c build/checker.inputs $@

.PHONY: build check check-clang check-kit check-db clean

SQLFLAGS = -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DISABLE_INTRINSIC

build/sqlite.o: vendor/sqlite/source.tar.gz vendor/sqlite/archive.sha256 vendor/sqlite/files.sha256 Makefile
	shasum -a 256 --check vendor/sqlite/archive.sha256
	mkdir -p build/sqlite
	tar -xzf $< -C build/sqlite sqlite3.c sqlite3.h
	shasum -a 256 --check vendor/sqlite/files.sha256
	$(TCC) $(SQLFLAGS) -c build/sqlite/sqlite3.c -o $@

build/s3tool: test/s3tool.c Makefile build/sqlite.o
	mkdir -p build
	$(TCC) $(CFLAGS) $(DBFLAGS) -o $@ test/s3tool.c build/sqlite.o

build/dbfault: test/dbfault.c build/langc
	$(TCC) $(CFLAGS) $(DBFLAGS) -o $@ $< $(filter-out src/main.c,$(SRC)) build/sqlite.o

check-db: build/langc build/s3tool build/dbfault
	build/s3tool
	build/dbfault

build: build/langc build/s2tool build/celltool build/treetool

TREE = test/treetool.c src/front/program.c src/front/u256.c src/front/base.c

build/treetool: $(TREE) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $(TREE)

CELL = test/celltool.c $(filter-out src/front/front.c,$(FRONT))

build/celltool: $(CELL) $(HEADERS)
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $(CELL)

build/s2tool: test/s2tool.c
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

build/kernel.c: domain/kernel.lang gen/embed.c
	mkdir -p build
	$(TCC) -run gen/embed.c domain/kernel.lang $@

build/langc: $(SRC) $(HEADERS) Makefile build/checker.h build/sqlite.o
	$(TCC) $(CFLAGS) $(DBFLAGS) -o $@ $(SRC) build/sqlite.o

check-clang: build/kernel.c build/checker.h build/sqlite.o
	$(CC) $(CLANG_FLAGS) $(DBFLAGS) $(SRC)
	$(CC) $(CLANG_FLAGS) $(DBFLAGS) test/s3tool.c
	$(CC) $(CLANG_FLAGS) $(DBFLAGS) test/dbfault.c
	$(CC) $(CLANG_FLAGS) test/s2tool.c
	$(CC) $(CLANG_FLAGS) $(CELL)
	$(CC) $(CLANG_FLAGS) $(TREE)

# Replay the original offline target with its own driver and front end.
# No kit code generator is linked into the Docket driver.
check-kit:
	mkdir -p build/kit/src/front
	cp -p test/kit/Makefile build/kit/
	cp -p src/*.h src/asm.c src/evm.c src/keccak.c src/lower.c test/kit/src/main.c build/kit/src/
	cp -p src/front/base.[ch] src/front/contract.[ch] src/front/u256.c src/front/parser.h test/kit/src/front/* build/kit/src/front/
	ln -sfn ../../test build/kit/test
	ln -sfn ../../examples build/kit/examples
	ln -sfn ../../gen build/kit/gen
	ln -sfn ../../domain build/kit/domain
	$(MAKE) -C build/kit check

.PHONY: check-front check-cells check-trees
check-cells: build/celltool
	build/celltool

check-trees: build/treetool
	build/treetool

check-front: build check-clang
	build/s2tool $(wildcard test/s2/*.lang)
	build/celltool
	build/treetool

MODEL = test/s4tool.c src/model.c src/reference.c src/preflight.c src/front/program.c src/front/u256.c src/front/base.c

build/s4tool: $(MODEL) src/model.h src/model_internal.h $(HEADERS) Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $(MODEL)

.PHONY: check-model
check-model: build/langc build/s2tool build/s4tool
	$(CC) $(CLANG_FLAGS) $(MODEL)
	build/s2tool --s4 domain/meaning.lang test/s4/policy.lang test/s4/exemption.lang test/s4/premature.lang
	build/s4tool

TARGET = src/asm.c src/wire.c src/target.c src/t6.c src/scan.c
TARGET_LIB = $(filter-out test/s4tool.c,$(MODEL)) src/storage.c src/commitment.c src/keccak.c $(TARGET)
STORAGE = $(TARGET_LIB) test/s4tool.c test/s5tool.c test/runtime.c
STORAGE_H = src/model.h src/model_internal.h src/storage.h src/keccak.h src/docket_evm.h src/asm.h src/t6_keccak.inc src/t6_air.inc $(HEADERS)

SCAN_TESTS = test/evmscantool.c test/bundle.c
build/evmscantool: $(TARGET_LIB) $(SCAN_TESTS) $(STORAGE_H) Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $(SCAN_TESTS) $(TARGET_LIB)

build/s5tool: $(STORAGE) $(STORAGE_H) Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -DDOCKET_S5 -o $@ $(STORAGE)

.PHONY: check-storage
build/docket-evm: $(TARGET_LIB) src/emit.c $(STORAGE_H) Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ src/emit.c $(TARGET_LIB)

check-storage: build/langc build/s2tool build/s5tool build/evmscantool build/docket-evm
	$(CC) $(CLANG_FLAGS) src/emit.c
	build/docket-evm 000 2 > build/ring.json
	build/docket-evm 101 128 > build/ring-max.json
	build/s2tool --s5 domain/storage.lang test/s5/entry.lang test/s5/bad-restore.lang
	$(CC) $(CLANG_FLAGS) $(SCAN_TESTS)
	build/evmscantool build/ring.json build/ring-max.json
	$(CC) $(CLANG_FLAGS) -DDOCKET_S5 $(STORAGE)
	build/s5tool

CLIENT = src/client.c src/keccak.c src/commitment.c src/front/u256.c build/runtimes.c
CLIENT_H = src/client.h $(STORAGE_H)
CORPUS = $(STORAGE) test/s6tool.c src/client.c src/recorded.c build/runtimes.c

build/client-gen: gen/client.c $(TARGET_LIB) $(CLIENT_H) Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ gen/client.c $(TARGET_LIB)

build/runtimes.c: build/client-gen
	build/client-gen > $@.tmp
	mv $@.tmp $@

build/s6tool: $(CORPUS) test/corpus.h src/recorded.h $(CLIENT_H) Makefile
	$(TCC) $(CFLAGS) -DDOCKET_S5 -DDOCKET_S6 -o $@ $(CORPUS)

WASM_CC ?= /opt/homebrew/opt/llvm/bin/clang
WASM_STACK = 262144
build/docket.wasm: WASM_STACK = 393216
WASM_FLAGS = --target=wasm32 -O1 -ffreestanding -fno-builtin -nostdlib -mno-bulk-memory -mno-bulk-memory-opt -mno-sign-ext \
	-Isrc/wasi -Wl,--no-entry,--strip-all,--export-memory,--stack-first,-z,stack-size=$(WASM_STACK) \
	-Xlinker --import-memory=docket_local_v1,memory -Wl,--initial-memory=524288,--max-memory=524288

build/notraptool: test/notraptool.c Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

build/esmtool: test/esmtool.c Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -o $@ $<

STARK = src/stark.c src/air_field.c src/air_input.c
STARK_H = src/stark.h src/air.h src/air_field.h src/air_witness.inc src/stark_air.inc src/stark_fri.inc src/stark_tree.inc src/air_bits.inc src/air_mont.inc

build/docket.wasm: $(CLIENT) $(CLIENT_H) $(STARK) $(STARK_H) src/wasi/command.c src/wasi/stdio.h src/wasi/string.h Makefile build/notraptool
	$(WASM_CC) $(CFLAGS) $(WASM_FLAGS) -fno-inline-functions -DDOCKET_STARK -o $@.tmp src/wasi/command.c $(CLIENT) $(STARK)
	wasm-validate $@.tmp
	build/notraptool --stark $@.tmp
	mv $@.tmp $@

build/docket.mjs: src/client.mjs build/docket.wasm build/docket-deploy.wasm build/client-gen build/esmtool
	build/client-gen build/docket.wasm build/docket-deploy.wasm > build/module.tmp.mjs
	cat src/client.mjs >> build/module.tmp.mjs
	node --check build/module.tmp.mjs
	build/esmtool build/module.tmp.mjs
	mv build/module.tmp.mjs $@

.PHONY: check-client
check-client: build/langc build/s2tool build/s6tool build/docket.mjs client-fixtures
	build/s2tool --s6 test/s6/client.lang test/s6/recorded.lang test/s6/bad-public.lang
	$(CC) $(CLANG_FLAGS) -DDOCKET_S5 -DDOCKET_S6 $(CORPUS) gen/client.c
	$(CC) $(CLANG_FLAGS) test/notraptool.c test/esmtool.c
	wasm-validate build/docket.wasm
	build/notraptool --stark build/docket.wasm
	node --check build/docket.mjs
	build/esmtool build/docket.mjs
	node --test test/client.test.mjs

DEPLOY = src/deploy.c src/keccak.c src/front/u256.c build/bundles.c
DEPLOY_H = src/deploy.h $(CLIENT_H)

build/deploy-gen: gen/deploy.c src/emit.c $(TARGET_LIB) $(DEPLOY_H) Makefile
	mkdir -p build
	$(TCC) $(CFLAGS) -DDOCKET_TABLE -o $@ gen/deploy.c src/emit.c $(TARGET_LIB)

build/bundles.c: build/deploy-gen
	build/deploy-gen > $@.tmp
	mv $@.tmp $@

build/docket-deploy.wasm: $(DEPLOY) $(DEPLOY_H) src/wasi/command.c src/wasi/stdio.h src/wasi/string.h Makefile build/notraptool
	$(WASM_CC) $(CFLAGS) $(WASM_FLAGS) -DDOCKET_DEPLOY -o $@.tmp src/wasi/command.c $(DEPLOY)
	wasm-validate $@.tmp
	build/notraptool $@.tmp
	mv $@.tmp $@

build/s7tool: $(DEPLOY) $(DEPLOY_H) test/s7tool.c Makefile
	$(TCC) $(CFLAGS) -o $@ test/s7tool.c $(DEPLOY)

.PHONY: check-deploy check-plan
check-plan: build/langc build/s2tool build/s7tool build/docket-evm
	build/s2tool --s7 test/s7/deploy.lang test/s7/bad-retry.lang
	$(CC) $(CLANG_FLAGS) -DDOCKET_TABLE gen/deploy.c src/emit.c test/s7tool.c $(DEPLOY)
	build/docket-evm 000 1 > build/plan-0.json
	build/docket-evm 001 2 > build/plan-1.json
	build/docket-evm 010 3 > build/plan-2.json
	build/docket-evm 011 4 > build/plan-3.json
	build/docket-evm 100 5 > build/plan-4.json
	build/docket-evm 101 127 > build/plan-5.json
	build/docket-evm 110 128 > build/plan-6.json
	build/docket-evm 111 128 > build/plan-7.json
	build/s7tool

check-deploy: check-plan build/docket-deploy.wasm build/docket.mjs
	wasm-validate build/docket-deploy.wasm
	build/notraptool build/docket-deploy.wasm
	build/esmtool build/docket.mjs
	wasmtime run --preload docket_local_v1=build/adiri.wat build/docket-deploy.wasm < build/adiri.plan > build/adiri.actual
	cmp build/adiri.expected build/adiri.actual
	wasmtime run --preload docket_local_v1=build/sepolia.wat build/docket-deploy.wasm < build/sepolia.plan > build/sepolia.actual
	cmp build/sepolia.expected build/sepolia.actual
	node --test test/deploy.test.mjs

# Keep the default gate usable on hosts without a Chromium browser.
.PHONY: check-browser
check-browser: check-client check-deploy
	node --test test/browser.mjs

AIR = src/air.c src/air_input.c src/air_hash.c src/air_field.c
SAT = test/sattool.c test/sat.c $(AIR) $(CLIENT)

.PHONY: check-air client-fixtures
client-fixtures: build/s6tool
	build/s6tool

build/sattool: $(SAT) src/air.h src/air_field.h src/air_witness.inc $(CLIENT_H) Makefile
	$(TCC) $(CFLAGS) -DDOCKET_AIR -o $@ $(SAT)

check-air: build/langc build/s2tool build/sattool client-fixtures
	build/s2tool --s8 test/s8/air.lang test/s8/bad-stop.lang
	$(CC) $(CLANG_FLAGS) -DDOCKET_AIR $(SAT)
	build/sattool

T4TEST = test/s9tool.c test/sat.c src/air.c src/air_hash.c $(STARK) $(CLIENT)
build/s9tool: $(T4TEST) $(STARK_H) $(CLIENT_H) Makefile
	$(TCC) $(CFLAGS) -DDOCKET_AIR -DDOCKET_STARK -o $@ $(T4TEST)

.PHONY: check-stark check-evm-verifier
.PHONY: stark-fixtures
stark-fixtures: build/s9tool client-fixtures
	build/s9tool

check-stark: build/langc build/s2tool build/docket.wasm stark-fixtures
	build/s2tool --s9 test/s9/stark.lang test/s9/bad-release.lang
	$(CC) $(CLANG_FLAGS) -DDOCKET_AIR -DDOCKET_STARK $(T4TEST)
	node --test test/stark.test.mjs

T6TEST = test/s10tool.c $(TARGET_LIB) src/air_field.c src/stark.c src/air_input.c src/client.c build/runtimes.c
build/s10tool: $(T6TEST) $(STARK_H) $(STORAGE_H) $(CLIENT_H) Makefile
	$(TCC) $(CFLAGS) -DDOCKET_STARK -o $@ $(T6TEST)

# Reuse a single pair of runtimes for all six programs. The extra
# two state changes each take billions of local EVM steps.
.PHONY: check-profile check-profile-write
check-profile: build/langc build/s2tool build/docket.wasm build/s9tool build/s10tool build/s11tool
	build/s2tool --s10 test/s10/profile.lang test/s10/bad-write.lang
	build/s2tool --s11 test/s11/retained.lang test/s11/bad-route.lang
	build/s9tool --profile
	node test/stark.test.mjs --profile
	build/s10tool --profile
	build/s11tool --ligero --profile

build/profile-evm: $(T6TEST) $(STARK_H) $(STORAGE_H) $(CLIENT_H) Makefile
	$(CC) $(CFLAGS) -O2 -DDOCKET_STARK -o $@ $(T6TEST)

check-profile-write: build/langc build/s2tool build/docket.wasm build/s9tool build/profile-evm
	build/s2tool --s10 test/s10/profile.lang test/s10/bad-write.lang
	build/s9tool --profile-write
	node test/stark.test.mjs --profile-write
	build/profile-evm --profile-write

check-evm-verifier: build/langc build/s2tool build/evmscantool build/s10tool stark-fixtures
	build/s2tool --s10 test/s10/verifier.lang test/s10/bad-write.lang
	$(CC) $(CLANG_FLAGS) -DDOCKET_STARK $(T6TEST)
	build/evmscantool
	build/s10tool

T7TEST = $(T6TEST) src/ligero.c
T7HDR = src/ligero.h src/ligero_rs.inc src/ligero_wire.inc test/ligero.inc
T7FLAGS = -DDOCKET_STARK -DDOCKET_LIGERO
build/s11tool: $(T7TEST) $(T7HDR) $(STARK_H) $(STORAGE_H) $(CLIENT_H) Makefile
	$(TCC) $(CFLAGS) $(T7FLAGS) -o $@ $(T7TEST)

.PHONY: check-ligero
check-ligero: build/langc build/s2tool build/s11tool stark-fixtures
	build/s2tool --s11 test/s11/ligero.lang test/s11/bad-route.lang
	$(CC) $(CLANG_FLAGS) $(T7FLAGS) $(T7TEST)
	build/s11tool --ligero

.PHONY: check-agent
build/s12tool: test/s12tool.c Makefile
	mkdir -p build
	$(CC) $(CLANG_FLAGS) $<
	$(TCC) $(CFLAGS) -o $@ $<

check-agent: build/langc build/s12tool
	build/s12tool

VERIFY = src/verify.c $(STARK) $(CLIENT)
build/docket-verify: $(VERIFY) $(STARK_H) $(CLIENT_H) Makefile
	$(CC) $(CLANG_FLAGS) -DDOCKET_STARK $(VERIFY)
	$(TCC) $(CFLAGS) -DDOCKET_STARK -o $@ $(VERIFY)

build/s13tool: test/s13tool.c src/json.c src/json.h src/mcp_proto.h $(STARK_H) $(CLIENT_H) Makefile
	mkdir -p build
	$(CC) $(CLANG_FLAGS) test/s13tool.c src/json.c
	$(TCC) $(CFLAGS) -o $@ test/s13tool.c src/json.c

.PHONY: check-discovery
check-discovery: build/langc build/docket-verify build/s13tool stark-fixtures
	build/langc check --json test/s13/verify.lang
	build/s13tool

check: check-front check-db check-model check-storage check-client check-deploy check-air check-stark check-evm-verifier check-profile check-ligero check-agent check-discovery check-kit

clean:
	rm -rf build
