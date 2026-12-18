//! Deterministic `wasm32-unknown-unknown` emitter for an `EfaProgram`.
//!
//! The module exports the six `wasm-abi-v1` symbols and imports nothing.
//! Boolean structure, the dual lattice, history bits, and two-phase budgets
//! execute as native `i32`/`i64` instructions. JSON atoms arrive pre-evaluated
//! in the fact frame.

use limes_efa::{EfaProgram, sliding_bucket_width_ms};
use limes_syntax::CompOp;
use limes_types::{DefaultPosture, WindowSpec};
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, ExportKind, ExportSection, Function,
    FunctionSection, Instruction, MemArg, MemorySection, MemoryType, Module, TypeSection, ValType,
};

use crate::CodegenError;
use crate::facts::{AllowArm, CEffect, CExpr, CommitMode, CompiledPolicy, compile_policy};
use crate::frame::{
    FLAG_HAS_CLEARANCE, FLAG_RETRYABLE, FLAG_VIOLATION, FRAME_LEN, OFF_CLEAR_COMP, OFF_CLEAR_CONF,
    OFF_CLEAR_INTEG, OFF_DELTA_STATUS, OFF_DELTAS, OFF_FLAGS, OFF_NRES_IN, OFF_RES_IN, OFF_SPLIT,
    OFF_TIMESTAMP, OFF_TOK_COMP, OFF_TOK_CONF, OFF_TOK_INTEG, OUT_LEN, OUT_NRES, OUT_TRIG,
    SYN_BUDGET, SYN_DEFAULT, SYN_DELTA, SYN_FAIL_BUDGET, SYN_FAIL_GUARD, SYN_FAIL_RULE,
    SYN_OVERFLOW, SYN_SPLIT,
};

const FN_SLOT_BASE: u32 = 5;
const FN_POP: u32 = 6;
const FN_EVICT: u32 = 7;
const FN_ADD_INFLIGHT: u32 = 8;
const FN_COMMIT: u32 = 9;
const FN_BUCKET_END: u32 = 10;

const STATE: u32 = 0;
const ENV: u32 = 1;
const ENV_LEN: u32 = 2;
const OUT: u32 = 3;
const OUT_CAP: u32 = 4;
const STOP: u32 = 5;
const ACC: u32 = 6;
const VERDICT: u32 = 7;
const WIN: u32 = 8;
const EXPLICIT: u32 = 9;
const ALLOW_RULE: u32 = 10;
const RETRY: u32 = 11;
const NTRIG: u32 = 12;
const NRES: u32 = 13;
const TMP: u32 = 14;
const TMP2: u32 = 15;
const BASE: u32 = 16;
const I: u32 = 17;
const C1: u32 = 18;
const I1: u32 = 19;
const K1: u32 = 20;
const C2: u32 = 21;
const I2: u32 = 22;
const K2: u32 = 23;
const COMMITTED: u32 = 24;
const INFLIGHT: u32 = 25;
const DELTA: u32 = 26;
const SUM: u32 = 27;
const TS: u32 = 28;

struct Asm {
    func: Function,
}

impl Asm {
    fn new(i32s: u32, i64s: u32) -> Self {
        let mut locals = Vec::new();
        if i32s > 0 {
            locals.push((i32s, ValType::I32));
        }
        if i64s > 0 {
            locals.push((i64s, ValType::I64));
        }
        Self {
            func: Function::new(locals),
        }
    }

    fn op(&mut self, inst: Instruction<'static>) {
        self.func.instruction(&inst);
    }

    fn get(&mut self, local: u32) {
        self.op(Instruction::LocalGet(local));
    }

    fn set(&mut self, local: u32) {
        self.op(Instruction::LocalSet(local));
    }

    fn tee(&mut self, local: u32) {
        self.op(Instruction::LocalTee(local));
    }

    fn i32(&mut self, value: i32) {
        self.op(Instruction::I32Const(value));
    }

    fn i64(&mut self, value: i64) {
        self.op(Instruction::I64Const(value));
    }

    fn end(&mut self) {
        self.op(Instruction::End);
    }

    fn iff(&mut self) {
        self.op(Instruction::If(BlockType::Empty));
    }

    fn els(&mut self) {
        self.op(Instruction::Else);
    }

    fn call(&mut self, func: u32) {
        self.op(Instruction::Call(func));
    }
}

fn mem(offset: u64, align: u32) -> MemArg {
    MemArg {
        offset,
        align,
        memory_index: 0,
    }
}

fn bit_mask(bit: u32) -> i64 {
    i64::from_le_bytes((1_u64 << (bit & 63)).to_le_bytes())
}

struct DataLayout {
    bytes: Vec<u8>,
    windows_at: u32,
    buckets_at: u32,
    sliding_at: u32,
}

fn build_data(program: &EfaProgram) -> DataLayout {
    let mut bytes = Vec::new();
    for budget in &program.budgets {
        let off = u32::try_from(budget.byte_offset).unwrap_or(0);
        bytes.extend_from_slice(&off.to_le_bytes());
    }
    while bytes.len() % 8 != 0 {
        bytes.push(0);
    }
    let windows_at = u32::try_from(bytes.len()).unwrap_or(0);
    for budget in &program.budgets {
        let ms = match budget.window {
            WindowSpec::Session => 0_u64,
            WindowSpec::SlidingMs(ms) => ms,
        };
        bytes.extend_from_slice(&ms.to_le_bytes());
    }
    let buckets_at = u32::try_from(bytes.len()).unwrap_or(0);
    for budget in &program.budgets {
        let width = match budget.window {
            WindowSpec::Session => 1_u64,
            WindowSpec::SlidingMs(ms) => sliding_bucket_width_ms(ms),
        };
        bytes.extend_from_slice(&width.to_le_bytes());
    }
    let sliding_at = u32::try_from(bytes.len()).unwrap_or(0);
    for budget in &program.budgets {
        let flag = match budget.window {
            WindowSpec::SlidingMs(_) => 1_u8,
            WindowSpec::Session => 0_u8,
        };
        bytes.push(flag);
    }
    DataLayout {
        bytes,
        windows_at,
        buckets_at,
        sliding_at,
    }
}

/// Compiles `program` to a hermetic `policy.wasm` byte buffer.
///
/// # Errors
/// Returns [`CodegenError::TooLarge`] when the program exceeds the fixed ABI masks.
pub fn compile_to_wasm(program: &EfaProgram) -> Result<Vec<u8>, CodegenError> {
    let compiled = compile_policy(program)?;
    let data = build_data(program);
    let default_allow = program.default_posture == DefaultPosture::Allow;
    let total = i32::try_from(program.layout.total_bytes).unwrap_or(i32::MAX);

    let mut types = TypeSection::new();
    types
        .ty()
        .function(Vec::<ValType>::new(), vec![ValType::I32]);
    types.ty().function(vec![ValType::I32], vec![ValType::I32]);
    types.ty().function(
        vec![
            ValType::I32,
            ValType::I32,
            ValType::I32,
            ValType::I32,
            ValType::I32,
        ],
        vec![ValType::I32],
    );
    types
        .ty()
        .function(vec![ValType::I32, ValType::I32], vec![ValType::I64]);
    types.ty().function(
        vec![ValType::I32, ValType::I32, ValType::I64],
        vec![ValType::I32],
    );
    types.ty().function(
        vec![ValType::I32, ValType::I32, ValType::I64, ValType::I64],
        Vec::<ValType>::new(),
    );
    types
        .ty()
        .function(vec![ValType::I32, ValType::I64], vec![ValType::I64]);

    let mut funcs = FunctionSection::new();
    for ty in [0_u32, 0, 1, 2, 2, 1, 3, 4, 4, 5, 6] {
        funcs.function(ty);
    }

    let mut memories = MemorySection::new();
    memories.memory(MemoryType {
        minimum: 2,
        maximum: Some(32),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export("limes_abi_version", ExportKind::Func, 0);
    exports.export("limes_session_state_size", ExportKind::Func, 1);
    exports.export("limes_init_session", ExportKind::Func, 2);
    exports.export("limes_eval_before_call", ExportKind::Func, 3);
    exports.export("limes_eval_after_call", ExportKind::Func, 4);

    let mut code = CodeSection::new();
    code.function(&emit_abi());
    code.function(&emit_size(total));
    code.function(&emit_init(total));
    code.function(&emit_before(&compiled, default_allow));
    code.function(&emit_after(&compiled));
    code.function(&emit_slot_base());
    code.function(&emit_pop());
    code.function(&emit_evict(&data));
    code.function(&emit_add_inflight());
    code.function(&emit_commit(&data));
    code.function(&emit_bucket_end(&data));

    let mut module = Module::new();
    module.section(&types);
    module.section(&funcs);
    module.section(&memories);
    module.section(&exports);
    module.section(&code);
    if !data.bytes.is_empty() {
        let mut data_sec = DataSection::new();
        let offset = ConstExpr::i32_const(0);
        data_sec.active(0, &offset, data.bytes);
        module.section(&data_sec);
    }
    Ok(module.finish())
}

fn emit_abi() -> Function {
    let mut asm = Asm::new(0, 0);
    asm.i32(1);
    asm.end();
    asm.func
}

fn emit_size(total: i32) -> Function {
    let mut asm = Asm::new(0, 0);
    asm.i32(total);
    asm.end();
    asm.func
}

fn emit_init(total: i32) -> Function {
    let mut asm = Asm::new(1, 0);
    const CUR: u32 = 1;
    asm.i32(0);
    asm.set(CUR);
    asm.op(Instruction::Block(BlockType::Empty));
    asm.op(Instruction::Loop(BlockType::Empty));
    asm.get(CUR);
    asm.i32(total);
    asm.op(Instruction::I32GeU);
    asm.op(Instruction::BrIf(1));
    asm.get(STATE);
    asm.get(CUR);
    asm.op(Instruction::I32Add);
    asm.i64(0);
    asm.op(Instruction::I64Store(mem(0, 3)));
    asm.get(CUR);
    asm.i32(8);
    asm.op(Instruction::I32Add);
    asm.set(CUR);
    asm.op(Instruction::Br(0));
    asm.end();
    asm.end();
    asm.get(STATE);
    asm.i32(0x4C49_4D53);
    asm.op(Instruction::I32Store(mem(0, 2)));
    asm.get(STATE);
    asm.i32(1);
    asm.op(Instruction::I32Store16(mem(4, 1)));
    asm.get(STATE);
    asm.i32(3);
    asm.op(Instruction::I32Store8(mem(9, 0)));
    asm.i32(0);
    asm.end();
    asm.func
}

fn emit_slot_base() -> Function {
    let mut asm = Asm::new(0, 0);
    asm.get(0);
    asm.i32(4);
    asm.op(Instruction::I32Mul);
    asm.op(Instruction::I32Load(mem(0, 2)));
    asm.end();
    asm.func
}

fn emit_entry_addr(asm: &mut Asm, state: u32, base: u32, index: u32) {
    asm.get(state);
    asm.get(base);
    asm.op(Instruction::I32Add);
    asm.i32(24);
    asm.op(Instruction::I32Add);
    asm.get(index);
    asm.i32(16);
    asm.op(Instruction::I32Mul);
    asm.op(Instruction::I32Add);
}

fn emit_pop() -> Function {
    let mut asm = Asm::new(5, 3);
    const LEN: u32 = 2;
    const IDX: u32 = 3;
    const SRC: u32 = 4;
    const DST: u32 = 5;
    const NEW_LEN: u32 = 6;
    const POPPED: u32 = 7;
    const TMP_TS: u32 = 8;
    const TMP_D: u32 = 9;

    asm.get(0);
    asm.get(1);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(16, 3)));
    asm.op(Instruction::I32WrapI64);
    asm.tee(LEN);
    asm.op(Instruction::I32Eqz);
    asm.iff();
    asm.i64(0);
    asm.op(Instruction::Return);
    asm.end();

    asm.get(0);
    asm.get(1);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(32, 3)));
    asm.set(POPPED);

    asm.i32(0);
    asm.set(IDX);
    asm.op(Instruction::Block(BlockType::Empty));
    asm.op(Instruction::Loop(BlockType::Empty));
    asm.get(IDX);
    asm.get(LEN);
    asm.i32(1);
    asm.op(Instruction::I32Sub);
    asm.op(Instruction::I32GeU);
    asm.op(Instruction::BrIf(1));
    asm.get(IDX);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.set(SRC);
    asm.get(IDX);
    asm.set(DST);
    emit_entry_addr(&mut asm, 0, 1, SRC);
    asm.op(Instruction::I64Load(mem(0, 3)));
    asm.set(TMP_TS);
    emit_entry_addr(&mut asm, 0, 1, SRC);
    asm.op(Instruction::I64Load(mem(8, 3)));
    asm.set(TMP_D);
    emit_entry_addr(&mut asm, 0, 1, DST);
    asm.get(TMP_TS);
    asm.op(Instruction::I64Store(mem(0, 3)));
    emit_entry_addr(&mut asm, 0, 1, DST);
    asm.get(TMP_D);
    asm.op(Instruction::I64Store(mem(8, 3)));
    asm.get(IDX);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.set(IDX);
    asm.op(Instruction::Br(0));
    asm.end();
    asm.end();

    asm.get(LEN);
    asm.i32(1);
    asm.op(Instruction::I32Sub);
    asm.set(NEW_LEN);
    asm.get(0);
    asm.get(1);
    asm.op(Instruction::I32Add);
    asm.get(NEW_LEN);
    asm.op(Instruction::I64ExtendI32U);
    asm.op(Instruction::I64Store(mem(16, 3)));
    emit_entry_addr(&mut asm, 0, 1, NEW_LEN);
    asm.i64(0);
    asm.op(Instruction::I64Store(mem(0, 3)));
    emit_entry_addr(&mut asm, 0, 1, NEW_LEN);
    asm.i64(0);
    asm.op(Instruction::I64Store(mem(8, 3)));
    asm.get(POPPED);
    asm.end();
    asm.func
}

fn emit_floor_store_committed(asm: &mut Asm, state: u32, base: u32, current: u32, sub: u32) {
    asm.get(current);
    asm.get(sub);
    asm.op(Instruction::I64Sub);
    asm.tee(sub);
    asm.i64(0);
    asm.op(Instruction::I64LtS);
    asm.iff();
    asm.i64(0);
    asm.set(current);
    asm.els();
    asm.get(sub);
    asm.set(current);
    asm.end();
    asm.get(state);
    asm.get(base);
    asm.op(Instruction::I32Add);
    asm.get(current);
    asm.op(Instruction::I64Store(mem(0, 3)));
}

fn emit_evict(data: &DataLayout) -> Function {
    let mut asm = Asm::new(4, 4);
    const BASE_L: u32 = 3;
    const LEN: u32 = 4;
    const SLIDING: u32 = 5;
    const POPPED: u32 = 7;
    const CUTOFF: u32 = 8;
    const WINDOW: u32 = 9;
    const COMMITTED_L: u32 = 10;

    asm.get(1);
    asm.call(FN_SLOT_BASE);
    asm.set(BASE_L);
    asm.i32(data.sliding_at as i32);
    asm.get(1);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I32Load8U(mem(0, 0)));
    asm.set(SLIDING);
    asm.get(SLIDING);
    asm.op(Instruction::I32Eqz);
    asm.iff();
    asm.get(BASE_L);
    asm.op(Instruction::Return);
    asm.end();

    asm.get(1);
    asm.i32(8);
    asm.op(Instruction::I32Mul);
    asm.i32(data.windows_at as i32);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(0, 3)));
    asm.set(WINDOW);
    asm.get(2);
    asm.get(WINDOW);
    asm.op(Instruction::I64LtU);
    asm.iff();
    asm.i64(0);
    asm.set(CUTOFF);
    asm.els();
    asm.get(2);
    asm.get(WINDOW);
    asm.op(Instruction::I64Sub);
    asm.set(CUTOFF);
    asm.end();

    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(0, 3)));
    asm.set(COMMITTED_L);

    asm.op(Instruction::Block(BlockType::Empty));
    asm.op(Instruction::Loop(BlockType::Empty));
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(16, 3)));
    asm.op(Instruction::I32WrapI64);
    asm.tee(LEN);
    asm.op(Instruction::I32Eqz);
    asm.op(Instruction::BrIf(1));
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(24, 3)));
    asm.get(CUTOFF);
    asm.op(Instruction::I64GtU);
    asm.op(Instruction::BrIf(1));
    asm.get(0);
    asm.get(BASE_L);
    asm.call(FN_POP);
    asm.set(POPPED);
    emit_floor_store_committed(&mut asm, 0, BASE_L, COMMITTED_L, POPPED);
    asm.op(Instruction::Br(0));
    asm.end();
    asm.end();
    asm.get(BASE_L);
    asm.end();
    asm.func
}

fn emit_add_inflight() -> Function {
    let mut asm = Asm::new(1, 2);
    const BASE_L: u32 = 3;
    const CUR: u32 = 4;
    const ROOM: u32 = 5;
    asm.get(1);
    asm.call(FN_SLOT_BASE);
    asm.set(BASE_L);
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(8, 3)));
    asm.set(CUR);
    asm.get(2);
    asm.i64(0);
    asm.op(Instruction::I64GtS);
    asm.iff();
    asm.i64(i64::MAX);
    asm.get(2);
    asm.op(Instruction::I64Sub);
    asm.set(ROOM);
    asm.get(CUR);
    asm.get(ROOM);
    asm.op(Instruction::I64GtS);
    asm.iff();
    asm.i32(-1);
    asm.op(Instruction::Return);
    asm.end();
    asm.end();
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.get(CUR);
    asm.get(2);
    asm.op(Instruction::I64Add);
    asm.op(Instruction::I64Store(mem(8, 3)));
    asm.i32(0);
    asm.end();
    asm.func
}

fn emit_commit(data: &DataLayout) -> Function {
    let mut asm = Asm::new(4, 4);
    const BASE_L: u32 = 4;
    const LEN: u32 = 5;
    const SLIDING: u32 = 6;
    const LAST_IDX: u32 = 7;
    const COMMITTED_L: u32 = 8;
    const POPPED: u32 = 9;
    const CUR: u32 = 10;
    const BUCKET_END: u32 = 11;

    asm.get(0);
    asm.get(1);
    asm.get(3);
    asm.call(FN_EVICT);
    asm.set(BASE_L);

    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(8, 3)));
    asm.set(CUR);
    asm.get(CUR);
    asm.get(2);
    asm.op(Instruction::I64Sub);
    asm.tee(POPPED);
    asm.i64(0);
    asm.op(Instruction::I64LtS);
    asm.iff();
    asm.i64(0);
    asm.set(CUR);
    asm.els();
    asm.get(POPPED);
    asm.set(CUR);
    asm.end();
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.get(CUR);
    asm.op(Instruction::I64Store(mem(8, 3)));

    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(0, 3)));
    asm.set(COMMITTED_L);

    asm.get(2);
    asm.i64(0);
    asm.op(Instruction::I64GtS);
    asm.iff();
    asm.i64(i64::MAX);
    asm.get(2);
    asm.op(Instruction::I64Sub);
    asm.set(POPPED);
    asm.get(COMMITTED_L);
    asm.get(POPPED);
    asm.op(Instruction::I64GtS);
    asm.iff();
    asm.op(Instruction::Return);
    asm.end();
    asm.end();

    asm.get(COMMITTED_L);
    asm.get(2);
    asm.op(Instruction::I64Add);
    asm.set(COMMITTED_L);
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.get(COMMITTED_L);
    asm.op(Instruction::I64Store(mem(0, 3)));

    asm.i32(data.sliding_at as i32);
    asm.get(1);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I32Load8U(mem(0, 0)));
    asm.set(SLIDING);
    asm.get(SLIDING);
    asm.op(Instruction::I32Eqz);
    asm.iff();
    asm.op(Instruction::Return);
    asm.end();

    asm.get(1);
    asm.get(3);
    asm.call(FN_BUCKET_END);
    asm.set(BUCKET_END);

    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(16, 3)));
    asm.op(Instruction::I32WrapI64);
    asm.set(LEN);

    // Coalesce into the active bucket when the back entry matches `BUCKET_END`.
    asm.get(LEN);
    asm.i32(0);
    asm.op(Instruction::I32GtU);
    asm.iff();
    asm.get(LEN);
    asm.i32(1);
    asm.op(Instruction::I32Sub);
    asm.set(LAST_IDX);
    emit_entry_addr(&mut asm, 0, BASE_L, LAST_IDX);
    asm.op(Instruction::I64Load(mem(0, 3)));
    asm.get(BUCKET_END);
    asm.op(Instruction::I64Eq);
    asm.iff();
    emit_entry_addr(&mut asm, 0, BASE_L, LAST_IDX);
    asm.op(Instruction::I64Load(mem(8, 3)));
    asm.set(CUR);
    emit_entry_addr(&mut asm, 0, BASE_L, LAST_IDX);
    asm.get(CUR);
    asm.get(2);
    asm.op(Instruction::I64Add);
    asm.op(Instruction::I64Store(mem(8, 3)));
    asm.op(Instruction::Return);
    asm.end();
    asm.end();

    asm.get(LEN);
    asm.i32(16);
    asm.op(Instruction::I32LtU);
    asm.iff();
    emit_entry_addr(&mut asm, 0, BASE_L, LEN);
    asm.get(BUCKET_END);
    asm.op(Instruction::I64Store(mem(0, 3)));
    emit_entry_addr(&mut asm, 0, BASE_L, LEN);
    asm.get(2);
    asm.op(Instruction::I64Store(mem(8, 3)));
    asm.get(0);
    asm.get(BASE_L);
    asm.op(Instruction::I32Add);
    asm.get(LEN);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64ExtendI32U);
    asm.op(Instruction::I64Store(mem(16, 3)));
    asm.end();
    asm.end();
    asm.func
}

fn emit_bucket_end(data: &DataLayout) -> Function {
    // Params: 0 = slot_idx: i32, 1 = ts: i64 -> i64
    let mut asm = Asm::new(0, 3);
    const WIDTH: u32 = 2;
    const START: u32 = 3;
    const REM: u32 = 4;

    asm.get(0);
    asm.i32(8);
    asm.op(Instruction::I32Mul);
    asm.i32(data.buckets_at as i32);
    asm.op(Instruction::I32Add);
    asm.op(Instruction::I64Load(mem(0, 3)));
    asm.set(WIDTH);

    asm.get(WIDTH);
    asm.i64(1);
    asm.op(Instruction::I64LeU);
    asm.iff();
    asm.get(1);
    asm.op(Instruction::Return);
    asm.end();

    asm.get(1);
    asm.get(WIDTH);
    asm.op(Instruction::I64DivU);
    asm.get(WIDTH);
    asm.op(Instruction::I64Mul);
    asm.set(START);

    asm.get(WIDTH);
    asm.i64(1);
    asm.op(Instruction::I64Sub);
    asm.set(REM);

    asm.i64(-1);
    asm.get(START);
    asm.op(Instruction::I64Sub);
    asm.get(REM);
    asm.op(Instruction::I64LtU);
    asm.iff();
    asm.i64(-1);
    asm.op(Instruction::Return);
    asm.end();

    asm.get(START);
    asm.get(REM);
    asm.op(Instruction::I64Add);
    asm.end();
    asm.func
}

fn emit_before(compiled: &CompiledPolicy, default_allow: bool) -> Function {
    let mut asm = Asm::new(19, 5);
    asm.get(ENV_LEN);
    asm.i32(FRAME_LEN as i32);
    asm.op(Instruction::I32LtU);
    asm.get(OUT_CAP);
    asm.i32(OUT_LEN as i32);
    asm.op(Instruction::I32LtU);
    asm.op(Instruction::I32Or);
    asm.op(Instruction::If(BlockType::Result(ValType::I32)));
    asm.i32(-1);
    asm.els();

    asm.i32(-1);
    asm.set(WIN);
    asm.get(ENV);
    asm.op(Instruction::I64Load(mem(OFF_TIMESTAMP as u64, 3)));
    asm.set(TS);

    for cap in &compiled.allows {
        if_stop0(&mut asm, |asm| {
            if_mask(asm, 0, u32::from(cap.index), |asm| {
                for arm in &cap.arms {
                    match arm {
                        AllowArm::Always => {
                            asm.i32(1);
                            asm.set(EXPLICIT);
                        }
                        AllowArm::When(expr) => {
                            emit_expr(asm, expr, SYN_FAIL_GUARD, true);
                            if_stop0(asm, |asm| {
                                asm.get(ACC);
                                asm.i32(1);
                                asm.op(Instruction::I32Eq);
                                asm.iff();
                                asm.i32(1);
                                asm.set(EXPLICIT);
                                asm.end();
                            });
                        }
                    }
                }
            });
        });
    }

    for rule in &compiled.rules {
        let verdict = i32::from(rule.verdict);
        let index = u32::from(rule.index);
        if_stop0(&mut asm, |asm| {
            if_mask(asm, 8, index, |asm| {
                match &rule.when {
                    None => {
                        asm.i32(1);
                        asm.set(ACC);
                    }
                    Some(expr) => emit_expr(asm, expr, SYN_FAIL_RULE, true),
                }
                if_stop0(asm, |asm| {
                    asm.get(ACC);
                    asm.i32(1);
                    asm.op(Instruction::I32Eq);
                    asm.iff();
                    emit_record_trig(asm, index);
                    if verdict == 0 {
                        asm.i32(1);
                        asm.set(ALLOW_RULE);
                    }
                    emit_update_winner(asm, index, verdict, rule.retryable);
                    asm.end();
                });
            });
        });
    }

    if_stop0(&mut asm, |asm| {
        asm.i32(0);
        asm.set(ACC);
        asm.get(EXPLICIT);
        asm.iff();
        asm.i32(1);
        asm.set(ACC);
        asm.end();
        asm.get(ALLOW_RULE);
        asm.iff();
        asm.i32(1);
        asm.set(ACC);
        asm.end();
        if default_allow {
            asm.i32(1);
            asm.set(ACC);
        }
        asm.get(ACC);
        asm.op(Instruction::I32Eqz);
        asm.iff();
        emit_deny(asm, SYN_DEFAULT);
        asm.els();
        asm.get(VERDICT);
        asm.i32(3);
        asm.op(Instruction::I32Eq);
        asm.iff();
        asm.i32(1);
        asm.set(STOP);
        asm.end();
        asm.end();
    });

    if_stop0(&mut asm, emit_split);

    for budget in &compiled.budgets {
        let index = u32::from(budget.index);
        if_stop0(&mut asm, |asm| {
            if_mask(asm, 16, index, |asm| {
                let sliding = budget.sliding;
                let ceiling = budget.ceiling;
                let body = move |asm: &mut Asm| emit_budget_body(asm, index, ceiling, sliding);
                match &budget.when {
                    None => body(asm),
                    Some(expr) => {
                        emit_expr(asm, expr, SYN_FAIL_BUDGET, true);
                        if_stop0(asm, |asm| {
                            asm.get(ACC);
                            asm.i32(1);
                            asm.op(Instruction::I32Eq);
                            asm.iff();
                            body(asm);
                            asm.end();
                        });
                    }
                }
            });
        });
    }

    if_stop0(&mut asm, emit_apply);
    emit_finalize(&mut asm);
    asm.i32(0);
    asm.end();
    asm.end();
    asm.func
}

fn emit_update_winner(asm: &mut Asm, index: u32, verdict: i32, retryable: bool) {
    asm.get(WIN);
    asm.i32(-1);
    asm.op(Instruction::I32Eq);
    asm.get(VERDICT);
    asm.i32(verdict);
    asm.op(Instruction::I32LtS);
    asm.op(Instruction::I32Or);
    asm.iff();
    asm.i32(index as i32);
    asm.set(WIN);
    asm.i32(i32::from(retryable));
    asm.set(RETRY);
    asm.end();
    asm.get(VERDICT);
    asm.i32(verdict);
    asm.op(Instruction::I32LtS);
    asm.iff();
    asm.i32(verdict);
    asm.set(VERDICT);
    asm.end();
}

fn emit_split(asm: &mut Asm) {
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_FLAGS as u64, 2)));
    asm.i32(FLAG_HAS_CLEARANCE as i32);
    asm.op(Instruction::I32And);
    asm.iff();
    load_ambient(asm);
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_CLEAR_CONF as u64, 2)));
    asm.set(C2);
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_CLEAR_INTEG as u64, 2)));
    asm.set(I2);
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_CLEAR_COMP as u64, 2)));
    asm.set(K2);
    emit_can_flow(asm);
    asm.get(ACC);
    asm.op(Instruction::I32Eqz);
    asm.iff();
    emit_deny(asm, SYN_SPLIT);
    asm.end();
    asm.end();

    if_stop0(asm, |asm| {
        asm.get(ENV);
        asm.op(Instruction::I32Load(mem(OFF_SPLIT as u64, 2)));
        asm.set(TMP);
        asm.get(TMP);
        asm.op(Instruction::I32Eqz);
        asm.iff();
        asm.els();
        asm.get(TMP);
        asm.i32(1);
        asm.op(Instruction::I32Eq);
        asm.iff();
        asm.get(ENV);
        asm.op(Instruction::I32Load(mem(OFF_FLAGS as u64, 2)));
        asm.i32(FLAG_HAS_CLEARANCE as i32);
        asm.op(Instruction::I32And);
        asm.op(Instruction::I32Eqz);
        asm.iff();
        emit_deny(asm, SYN_SPLIT);
        asm.els();
        load_ambient(asm);
        asm.get(ENV);
        asm.op(Instruction::I32Load(mem(OFF_CLEAR_CONF as u64, 2)));
        asm.set(C2);
        asm.get(ENV);
        asm.op(Instruction::I32Load(mem(OFF_CLEAR_INTEG as u64, 2)));
        asm.set(I2);
        asm.get(ENV);
        asm.op(Instruction::I32Load(mem(OFF_CLEAR_COMP as u64, 2)));
        asm.set(K2);
        contaminate_token(asm);
        emit_can_flow(asm);
        asm.get(ACC);
        asm.op(Instruction::I32Eqz);
        asm.iff();
        emit_deny(asm, SYN_SPLIT);
        asm.els();
        asm.get(VERDICT);
        asm.i32(1);
        asm.op(Instruction::I32LtS);
        asm.iff();
        asm.i32(1);
        asm.set(VERDICT);
        asm.end();
        asm.end();
        asm.end();
        asm.els();
        emit_deny(asm, SYN_SPLIT);
        asm.end();
        asm.end();
    });
}

fn load_ambient(asm: &mut Asm) {
    asm.get(STATE);
    asm.op(Instruction::I32Load8U(mem(8, 0)));
    asm.set(C1);
    asm.get(STATE);
    asm.op(Instruction::I32Load8U(mem(9, 0)));
    asm.set(I1);
    asm.get(STATE);
    asm.op(Instruction::I32Load(mem(12, 2)));
    asm.set(K1);
}

fn contaminate_token(asm: &mut Asm) {
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_TOK_CONF as u64, 2)));
    asm.set(TMP);
    asm.get(C1);
    asm.get(TMP);
    asm.op(Instruction::I32LtU);
    asm.iff();
    asm.get(TMP);
    asm.set(C1);
    asm.end();
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_TOK_INTEG as u64, 2)));
    asm.set(TMP);
    asm.get(I1);
    asm.get(TMP);
    asm.op(Instruction::I32GtU);
    asm.iff();
    asm.get(TMP);
    asm.set(I1);
    asm.end();
    asm.get(K1);
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_TOK_COMP as u64, 2)));
    asm.op(Instruction::I32Or);
    asm.set(K1);
}

fn emit_can_flow(asm: &mut Asm) {
    asm.i32(1);
    asm.set(ACC);
    asm.get(C1);
    asm.get(C2);
    asm.op(Instruction::I32GtU);
    asm.iff();
    asm.i32(0);
    asm.set(ACC);
    asm.end();
    asm.get(I1);
    asm.get(I2);
    asm.op(Instruction::I32LtU);
    asm.iff();
    asm.i32(0);
    asm.set(ACC);
    asm.end();
    asm.get(K1);
    asm.get(K2);
    asm.i32(-1);
    asm.op(Instruction::I32Xor);
    asm.op(Instruction::I32And);
    asm.iff();
    asm.i32(0);
    asm.set(ACC);
    asm.end();
}

fn emit_budget_body(asm: &mut Asm, index: u32, ceiling: i64, sliding: bool) {
    asm.get(ENV);
    asm.op(Instruction::I32Load8U(mem(
        (OFF_DELTA_STATUS + index as usize) as u64,
        0,
    )));
    asm.i32(1);
    asm.op(Instruction::I32Ne);
    asm.iff();
    emit_deny(asm, SYN_DELTA);
    asm.end();
    if_stop0(asm, |asm| {
        asm.get(ENV);
        asm.op(Instruction::I64Load(mem(
            (OFF_DELTAS + (index as usize) * 8) as u64,
            3,
        )));
        asm.set(DELTA);
        asm.get(STATE);
        asm.i32(index as i32);
        asm.get(TS);
        asm.call(FN_EVICT);
        asm.set(BASE);
        asm.get(STATE);
        asm.get(BASE);
        asm.op(Instruction::I32Add);
        asm.op(Instruction::I64Load(mem(0, 3)));
        asm.set(COMMITTED);
        asm.get(STATE);
        asm.get(BASE);
        asm.op(Instruction::I32Add);
        asm.op(Instruction::I64Load(mem(8, 3)));
        asm.set(INFLIGHT);
        if sliding {
            asm.get(STATE);
            asm.get(BASE);
            asm.op(Instruction::I32Add);
            asm.op(Instruction::I64Load(mem(16, 3)));
            asm.op(Instruction::I32WrapI64);
            asm.set(TMP2);
            asm.get(TMP2);
            asm.i32(16);
            asm.op(Instruction::I32GeU);
            asm.iff();
            asm.i32(index as i32);
            asm.get(TS);
            asm.call(FN_BUCKET_END);
            asm.set(SUM);
            asm.get(TMP2);
            asm.i32(1);
            asm.op(Instruction::I32Sub);
            asm.set(TMP);
            emit_entry_addr(asm, STATE, BASE, TMP);
            asm.op(Instruction::I64Load(mem(0, 3)));
            asm.get(SUM);
            asm.op(Instruction::I64Ne);
            asm.iff();
            emit_deny(asm, SYN_BUDGET);
            asm.end();
            asm.end();
        }
        if_stop0(asm, |asm| {
            emit_checked_add(asm, COMMITTED, INFLIGHT);
            if_stop0(asm, |asm| {
                asm.get(SUM);
                asm.set(INFLIGHT);
                emit_checked_add(asm, INFLIGHT, DELTA);
            });
            if_stop0(asm, |asm| {
                asm.get(SUM);
                asm.i64(ceiling);
                asm.op(Instruction::I64GtS);
                asm.iff();
                emit_deny(asm, SYN_BUDGET);
                asm.els();
                emit_push_res(asm, index);
                asm.end();
            });
        });
    });
}

fn emit_checked_add(asm: &mut Asm, left: u32, right: u32) {
    asm.get(right);
    asm.i64(0);
    asm.op(Instruction::I64GtS);
    asm.iff();
    asm.i64(i64::MAX);
    asm.get(right);
    asm.op(Instruction::I64Sub);
    asm.set(SUM);
    asm.get(left);
    asm.get(SUM);
    asm.op(Instruction::I64GtS);
    asm.iff();
    emit_deny(asm, SYN_OVERFLOW);
    asm.els();
    asm.get(left);
    asm.get(right);
    asm.op(Instruction::I64Add);
    asm.set(SUM);
    asm.end();
    asm.els();
    asm.get(left);
    asm.get(right);
    asm.op(Instruction::I64Add);
    asm.set(SUM);
    asm.end();
}

fn emit_push_res(asm: &mut Asm, slot: u32) {
    asm.get(OUT);
    asm.i32(crate::frame::OUT_RES as i32);
    asm.op(Instruction::I32Add);
    asm.get(NRES);
    asm.i32(4);
    asm.op(Instruction::I32Shl);
    asm.op(Instruction::I32Add);
    asm.tee(TMP);
    asm.i32(slot as i32);
    asm.op(Instruction::I32Store(mem(0, 2)));
    asm.get(TMP);
    asm.get(DELTA);
    asm.op(Instruction::I64Store(mem(8, 3)));
    asm.get(NRES);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.set(NRES);
}

fn emit_apply(asm: &mut Asm) {
    asm.i32(0);
    asm.set(I);
    asm.op(Instruction::Block(BlockType::Empty));
    asm.op(Instruction::Loop(BlockType::Empty));
    asm.get(I);
    asm.get(NRES);
    asm.op(Instruction::I32GeU);
    asm.op(Instruction::BrIf(1));
    asm.get(STOP);
    asm.op(Instruction::BrIf(1));
    asm.get(OUT);
    asm.i32(crate::frame::OUT_RES as i32);
    asm.op(Instruction::I32Add);
    asm.get(I);
    asm.i32(4);
    asm.op(Instruction::I32Shl);
    asm.op(Instruction::I32Add);
    asm.tee(TMP);
    asm.op(Instruction::I32Load(mem(0, 2)));
    asm.set(TMP2);
    asm.get(TMP);
    asm.op(Instruction::I64Load(mem(8, 3)));
    asm.set(DELTA);
    asm.get(STATE);
    asm.get(TMP2);
    asm.get(DELTA);
    asm.call(FN_ADD_INFLIGHT);
    asm.i32(0);
    asm.op(Instruction::I32LtS);
    asm.iff();
    emit_deny(asm, SYN_OVERFLOW);
    asm.op(Instruction::Br(2));
    asm.end();
    asm.get(I);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.set(I);
    asm.op(Instruction::Br(0));
    asm.end();
    asm.end();
}

fn emit_finalize(asm: &mut Asm) {
    asm.get(VERDICT);
    asm.i32(3);
    asm.op(Instruction::I32Eq);
    asm.iff();
    asm.i32(1);
    asm.set(NTRIG);
    asm.i32(0);
    asm.set(NRES);
    asm.get(OUT);
    asm.get(WIN);
    asm.op(Instruction::I32Store(mem(OUT_TRIG as u64, 2)));
    asm.end();

    asm.i32(0);
    asm.set(TMP);
    asm.get(VERDICT);
    asm.i32(3);
    asm.op(Instruction::I32Eq);
    asm.iff();
    asm.get(RETRY);
    asm.set(TMP);
    asm.end();
    asm.get(VERDICT);
    asm.i32(2);
    asm.op(Instruction::I32Eq);
    asm.iff();
    asm.i32((FLAG_RETRYABLE | FLAG_VIOLATION) as i32);
    asm.set(TMP);
    asm.end();

    asm.get(OUT);
    asm.get(VERDICT);
    asm.op(Instruction::I32Store(mem(0, 2)));
    asm.get(OUT);
    asm.get(WIN);
    asm.op(Instruction::I32Store(mem(4, 2)));
    asm.get(OUT);
    asm.get(TMP);
    asm.op(Instruction::I32Store(mem(8, 2)));
    asm.get(OUT);
    asm.get(NTRIG);
    asm.op(Instruction::I32Store(mem(12, 2)));
    asm.get(OUT);
    asm.get(NRES);
    asm.op(Instruction::I32Store(mem(OUT_NRES as u64, 2)));
}

fn emit_after(compiled: &CompiledPolicy) -> Function {
    let mut asm = Asm::new(19, 5);
    asm.get(ENV_LEN);
    asm.i32(FRAME_LEN as i32);
    asm.op(Instruction::I32LtU);
    asm.op(Instruction::If(BlockType::Result(ValType::I32)));
    asm.i32(-1);
    asm.els();
    asm.get(ENV);
    asm.op(Instruction::I64Load(mem(OFF_TIMESTAMP as u64, 3)));
    asm.set(TS);
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_FLAGS as u64, 2)));
    asm.i32(1);
    asm.op(Instruction::I32And);
    asm.set(EXPLICIT);
    asm.get(ENV);
    asm.op(Instruction::I32Load(mem(OFF_NRES_IN as u64, 2)));
    asm.set(NRES);
    asm.i32(0);
    asm.set(I);
    asm.op(Instruction::Block(BlockType::Empty));
    asm.op(Instruction::Loop(BlockType::Empty));
    asm.get(I);
    asm.get(NRES);
    asm.op(Instruction::I32GeU);
    asm.op(Instruction::BrIf(1));
    asm.get(ENV);
    asm.i32(OFF_RES_IN as i32);
    asm.op(Instruction::I32Add);
    asm.get(I);
    asm.i32(4);
    asm.op(Instruction::I32Shl);
    asm.op(Instruction::I32Add);
    asm.tee(TMP);
    asm.op(Instruction::I32Load(mem(0, 2)));
    asm.set(TMP2);
    asm.get(TMP);
    asm.op(Instruction::I64Load(mem(8, 3)));
    asm.set(DELTA);
    asm.get(STATE);
    asm.get(TMP2);
    asm.get(DELTA);
    asm.get(TS);
    asm.call(FN_COMMIT);
    asm.get(I);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.set(I);
    asm.op(Instruction::Br(0));
    asm.end();
    asm.end();

    for effect in &compiled.effects {
        if_mask(&mut asm, 0, u32::from(effect.index), |asm| {
            asm.get(EXPLICIT);
            asm.iff();
            emit_effect_taints(
                asm,
                effect.error_conf,
                effect.error_integ,
                effect.error_comp,
            );
            asm.els();
            emit_effect_taints(
                asm,
                effect.result_conf,
                effect.result_integ,
                effect.result_comp,
            );
            if let Some(bit) = effect.history_bit {
                match &effect.commit {
                    CommitMode::Always => emit_set_history(asm, bit),
                    CommitMode::When(expr) => {
                        emit_expr(asm, expr, 0, false);
                        asm.get(ACC);
                        asm.i32(1);
                        asm.op(Instruction::I32Eq);
                        asm.iff();
                        emit_set_history(asm, bit);
                        asm.end();
                    }
                }
            }
            asm.end();
        });
    }
    asm.i32(0);
    asm.end();
    asm.end();
    asm.func
}

fn emit_effect_taints(asm: &mut Asm, conf: Option<u8>, integ: Option<u8>, comp_mask: u32) {
    if let Some(level) = conf {
        asm.get(STATE);
        asm.op(Instruction::I32Load8U(mem(8, 0)));
        asm.i32(i32::from(level));
        asm.op(Instruction::I32LtU);
        asm.iff();
        asm.get(STATE);
        asm.i32(i32::from(level));
        asm.op(Instruction::I32Store8(mem(8, 0)));
        asm.end();
    }
    if let Some(level) = integ {
        asm.get(STATE);
        asm.op(Instruction::I32Load8U(mem(9, 0)));
        asm.i32(i32::from(level));
        asm.op(Instruction::I32GtU);
        asm.iff();
        asm.get(STATE);
        asm.i32(i32::from(level));
        asm.op(Instruction::I32Store8(mem(9, 0)));
        asm.end();
    }
    if comp_mask != 0 {
        asm.get(STATE);
        asm.get(STATE);
        asm.op(Instruction::I32Load(mem(12, 2)));
        asm.i32(i32::from_ne_bytes(comp_mask.to_ne_bytes()));
        asm.op(Instruction::I32Or);
        asm.op(Instruction::I32Store(mem(12, 2)));
    }
}

fn emit_set_history(asm: &mut Asm, bit: u16) {
    let word = u64::from(bit / 64);
    let mask = bit_mask(u32::from(bit % 64));
    let offset = 0x10 + word * 8;
    asm.get(STATE);
    asm.get(STATE);
    asm.op(Instruction::I64Load(mem(offset, 3)));
    asm.i64(mask);
    asm.op(Instruction::I64Or);
    asm.op(Instruction::I64Store(mem(offset, 3)));
}

fn emit_expr(asm: &mut Asm, expr: &CExpr, fault: u32, fault_on_error: bool) {
    match expr {
        CExpr::Bool(value) => {
            asm.i32(i32::from(*value));
            asm.set(ACC);
        }
        CExpr::Not(inner) => {
            emit_expr(asm, inner, fault, fault_on_error);
            if_stop0(asm, |asm| {
                asm.get(ACC);
                asm.op(Instruction::I32Eqz);
                asm.set(ACC);
            });
        }
        CExpr::And(left, right) => {
            emit_expr(asm, left, fault, fault_on_error);
            if_stop0(asm, |asm| {
                asm.get(ACC);
                asm.i32(1);
                asm.op(Instruction::I32Eq);
                asm.iff();
                emit_expr(asm, right, fault, fault_on_error);
                asm.end();
            });
        }
        CExpr::Or(left, right) => {
            emit_expr(asm, left, fault, fault_on_error);
            if_stop0(asm, |asm| {
                asm.get(ACC);
                asm.op(Instruction::I32Eqz);
                asm.iff();
                emit_expr(asm, right, fault, fault_on_error);
                asm.end();
            });
        }
        CExpr::SessionConf { op, level } => emit_session_cmp(asm, 8, *op, *level),
        CExpr::SessionInteg { op, level } => emit_session_cmp(asm, 9, *op, *level),
        CExpr::ConfIn(levels) => emit_level_in(asm, 8, levels),
        CExpr::IntegIn(levels) => emit_level_in(asm, 9, levels),
        CExpr::HasCompartment(bit_mask) => {
            asm.get(STATE);
            asm.op(Instruction::I32Load(mem(12, 2)));
            asm.i32(i32::from_ne_bytes(bit_mask.to_ne_bytes()));
            asm.op(Instruction::I32And);
            asm.i32(0);
            asm.op(Instruction::I32Ne);
            asm.set(ACC);
        }
        CExpr::History(bit) => emit_history_test(asm, *bit),
        CExpr::Atom(index) => emit_atom(asm, *index, fault, fault_on_error),
    }
}

fn emit_session_cmp(asm: &mut Asm, offset: u64, op: CompOp, level: u8) {
    asm.get(STATE);
    asm.op(Instruction::I32Load8U(mem(offset, 0)));
    asm.i32(i32::from(level));
    emit_rel(asm, op);
    asm.set(ACC);
}

fn emit_rel(asm: &mut Asm, op: CompOp) {
    let inst = match op {
        CompOp::Eq => Instruction::I32Eq,
        CompOp::Ne => Instruction::I32Ne,
        CompOp::Lt => Instruction::I32LtU,
        CompOp::Le => Instruction::I32LeU,
        CompOp::Gt => Instruction::I32GtU,
        CompOp::Ge => Instruction::I32GeU,
    };
    asm.op(inst);
}

fn emit_level_in(asm: &mut Asm, offset: u64, levels: &[u8]) {
    asm.i32(0);
    asm.set(ACC);
    asm.get(STATE);
    asm.op(Instruction::I32Load8U(mem(offset, 0)));
    asm.set(TMP);
    for level in levels {
        asm.get(TMP);
        asm.i32(i32::from(*level));
        asm.op(Instruction::I32Eq);
        asm.iff();
        asm.i32(1);
        asm.set(ACC);
        asm.end();
    }
}

fn emit_history_test(asm: &mut Asm, bit: Option<u16>) {
    let Some(bit) = bit else {
        asm.i32(0);
        asm.set(ACC);
        return;
    };
    let word = u64::from(bit / 64);
    let mask = bit_mask(u32::from(bit % 64));
    asm.get(STATE);
    asm.op(Instruction::I64Load(mem(0x10 + word * 8, 3)));
    asm.i64(mask);
    asm.op(Instruction::I64And);
    asm.op(Instruction::I64Eqz);
    asm.op(Instruction::I32Eqz);
    asm.set(ACC);
}

fn emit_atom(asm: &mut Asm, index: u16, fault: u32, fault_on_error: bool) {
    asm.get(ENV);
    asm.op(Instruction::I32Load8U(mem(
        (crate::frame::OFF_ATOMS + usize::from(index)) as u64,
        0,
    )));
    asm.set(TMP);
    if fault_on_error {
        asm.get(TMP);
        asm.i32(2);
        asm.op(Instruction::I32Eq);
        asm.iff();
        emit_deny(asm, fault);
        asm.els();
        asm.get(TMP);
        asm.set(ACC);
        asm.end();
    } else {
        asm.get(TMP);
        asm.i32(1);
        asm.op(Instruction::I32Eq);
        asm.iff();
        asm.i32(1);
        asm.set(ACC);
        asm.els();
        asm.i32(0);
        asm.set(ACC);
        asm.end();
    }
}

fn emit_record_trig(asm: &mut Asm, index: u32) {
    asm.get(NTRIG);
    asm.i32(crate::frame::MAX_TRIG as i32);
    asm.op(Instruction::I32LtU);
    asm.iff();
    asm.get(OUT);
    asm.i32(OUT_TRIG as i32);
    asm.op(Instruction::I32Add);
    asm.get(NTRIG);
    asm.i32(2);
    asm.op(Instruction::I32Shl);
    asm.op(Instruction::I32Add);
    asm.i32(index as i32);
    asm.op(Instruction::I32Store(mem(0, 2)));
    asm.end();
    asm.get(NTRIG);
    asm.i32(1);
    asm.op(Instruction::I32Add);
    asm.set(NTRIG);
}

fn emit_deny(asm: &mut Asm, code: u32) {
    asm.i32(1);
    asm.set(STOP);
    asm.i32(3);
    asm.set(VERDICT);
    asm.i32(code as i32);
    asm.set(WIN);
    asm.i32(0);
    asm.set(RETRY);
}

fn if_stop0(asm: &mut Asm, body: impl FnOnce(&mut Asm)) {
    asm.get(STOP);
    asm.op(Instruction::I32Eqz);
    asm.iff();
    body(asm);
    asm.end();
}

fn if_mask(asm: &mut Asm, mask_off: u64, bit: u32, body: impl FnOnce(&mut Asm)) {
    asm.get(ENV);
    asm.op(Instruction::I64Load(mem(mask_off, 3)));
    asm.i64(bit_mask(bit));
    asm.op(Instruction::I64And);
    asm.op(Instruction::I64Eqz);
    asm.op(Instruction::I32Eqz);
    asm.iff();
    body(asm);
    asm.end();
}

// Silence unused import if a future edit drops CEffect from a signature.
const _: Option<fn(&CEffect)> = None;
