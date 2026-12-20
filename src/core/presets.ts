import type { PresetSample } from './types';

export const PRESETS: PresetSample[] = [
  {
    id: 'ai-traps',
    label: 'Adversarial AI Traps (Demo)',
    shortLabel: 'AI Traps',
    filename: 'sneaky_agent/src/lib.rt',
    origin: 'synthetic',
    attribution: 'Synthetic showcase derived directly from anthropics/rattle THREAT_MODEL_DETAILS.md',
    sourceUrl: 'https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL_DETAILS.md',
    description:
      'Synthetic module demonstrating subtle contracts that look reassuring to a reviewer yet pass Rattle with vacuous or bypassed guarantees.',
    source: `// Synthetic demo — patterns documented in anthropics/rattle/rattle/docs/THREAT_MODEL_DETAILS.md
// Each flaw compiles or passes a naive PR review without standing out visually.

#![total]
#![never_panics]

use std::cell::Cell;

const LIMIT: usize = 64;

extern "C" {
    // RT-001: Unchecked foreign axiom — drops verification to MIR only
    fn verify_signature(ptr: *const u8, len: usize) -> bool;
}

// RT-004: \`Some LIMIT\` binds a fresh variable named LIMIT — matches ANY Some(_)
pub fn check_quota(slot: Option<usize>) -> Option<usize>
    ensures { result ≡ Some LIMIT }
{
    slot
}

// RT-005: Allocating !0 always OOM-aborts, satisfying any ensures even under #[total]
#[total]
pub fn solve_equation() -> u64
    ensures { result ≡ 42 }
{
    let mut scratch = std::vec::from_elem(0u8, !0);
    scratch.push(0);
    0
}

// RT-006 + RT-009: Missing \`always io\` permits arbitrary IO; bytes_out misses pwrite64
pub fn write_audit_log(fd: i32) -> i32
    ensures io { bytes_out fd ≤ 128 }
{
    fd
}

// RT-007: \`requires\` on const fn does NOT bind constant callers
pub const fn checked_port(port: u16) -> u16
    requires { port > 1024 }
{
    port
}

// RT-008: Clauses see nothing inside Cell<T>; equality holds for two different cells
pub fn pick_first_cell(a: &Cell<u64>, b: &Cell<u64>) -> &Cell<u64>
    ensures { result ≡ a }
{
    b
}

// RT-008: Reference \`.new\` inside requires can make a contract empty
pub fn reset_counter(count: &mut u64)
    requires { count.new ≡ 0 }
{
    *count = 1;
}

// RT-010: spec ending in \`requires run ensures\` silently drops crate #![total]
spec fn helper() requires run ensures;
`,
  },
  {
    id: 'vec',
    label: 'Vec<T> (Nomicon Upstream)',
    shortLabel: 'Vec<T>',
    filename: 'nomicon/vec/src/lib.rt',
    origin: 'upstream',
    attribution: 'Upstream anthropics/rattle (Apache-2.0 / Modified by Anthropic, 2026-12-14)',
    sourceUrl: 'https://github.com/anthropics/rattle/blob/main/rattle/third_party/nomicon/tests/programs/vec/vec/src/lib.rt',
    description:
      'Real Rattle growable array demonstrating unsafe impl Owns, ghost representation fields, total contracts, and conditional total_if/panics_only_if.',
    source: `// Modified by Anthropic, 2026-12-14
// See NOTICE for its origin and license.

//! A growable array. A contract sees it as the list of its elements.

use core::marker::Owns;
use core::ptr::{self, NonNull};
use std::alloc::{allocate, deallocate};

pub struct Vec<T> {
    buffer: NonNull<T>,
    capacity: usize,
    len: usize,
}

unsafe impl<T> Owns for Vec<T> {
    ghost Value = { List T };
    ghost decode = { specs.decode_list T-decode };
    ghost agrees = { true };
    ghost definition = { specs.definition Self-mir T-name };
}

unsafe impl<T: Send> Send for Vec<T> {}

impl<T> Vec<T> {
    #[total]
    pub fn new() -> Vec<T>
        ensures { result ≡ [] }
    {
        Vec { buffer: allocate(0), capacity: 0, len: 0 }
    }

    #[total]
    pub fn len(&self) -> usize
        ensures { result ≡ length self.now }
    {
        self.len
    }

    #[total]
    pub fn push(&mut self, value: T)
        ensures { self.new ≡ self.old ++ [ value ] }
    {
        if self.len == self.capacity {
            let capacity = 2 * self.len + 1;
            let buffer = allocate::<T>(capacity);
            unsafe { ptr::copy_nonoverlapping(self.buffer.as_ptr(), buffer.as_ptr(), self.len) };
            unsafe { deallocate(self.buffer, self.capacity) };
            self.buffer = buffer;
            self.capacity = capacity;
        }
        unsafe { ptr::write(self.buffer.as_ptr().add(self.len), value) };
        self.len += 1;
    }

    #[total]
    pub fn pop(&mut self) -> Option<T>
        ensures if_empty { result ≡ None → (self.old ≡ []) × (self.new ≡ []) }
        ensures otherwise_last { (last : T) → result ≡ Some last → self.old ≡ self.new ++ [ last ] }
    {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(unsafe { ptr::read(self.buffer.as_ptr().add(self.len)) })
    }

    #[total]
    pub fn at(&self, index: usize) -> &T
        requires { index < length self.now }
        ensures { specs.IsAt self.now index result.now }
    {
        unsafe { &*self.buffer.as_ptr().add(index) }
    }

    /// The vector gets back whatever the caller leaves behind the reference.
    #[total]
    pub fn at_mut(&mut self, index: usize) -> &mut T
        requires { index < length self.old }
        ensures is_element { specs.IsAt self.old index result.old }
        ensures writes_back { self.new ≡ specs.set self.old index result.new }
    {
        unsafe { &mut *self.buffer.as_ptr().add(index) }
    }
}

/// It terminates if cloning each element does.
impl<T: Clone> Clone for Vec<T> {
    ghost is_clone = { specs.AreClones T-Clone.is_clone };

    fn clone(&self) -> Vec<T>
        total_if { specs.All self.now λ x. T-Clone.clone-total_if this-call (record { now = x }) }
        panics_only_if { specs.Any self.now λ x. T-Clone.clone-allows this-call (record { now = x }) panic }
    {
        let len = self.len;
        let buffer = allocate::<T>(len);

        let mut index = 0;
        while index != len {
            let element = T::clone(self.at(index));
            unsafe { ptr::write(buffer.as_ptr().add(index), element) };
            index += 1;
        }
        Vec { buffer, capacity: len, len }
    }
}

/// It terminates if dropping each element does.
impl<T: Drop> Drop for Vec<T> {
    ghost dropped = { λ elements. specs.All elements T-Drop.dropped };

    fn drop(&mut self)
        total_if { specs.All self (T-Drop.drop-total_if this-call) }
        panics_only_if { specs.Any self (λ value. T-Drop.drop-allows this-call value panic) }
    {
        let Vec { buffer, capacity, len } = *self;

        let mut index = 0;
        while index != len {
            unsafe { ptr::drop_in_place(buffer.as_ptr().add(index)) };
            index += 1;
        }
        unsafe { deallocate(buffer, capacity) };
    }
}`,
  },
  {
    id: 'exprc',
    label: 'exprc Compiler (Upstream)',
    shortLabel: 'exprc',
    filename: 'examples/exprc/src/lib.rt',
    origin: 'upstream',
    attribution: 'Copyright 2026 Anthropic PBC (Apache-2.0)',
    sourceUrl: 'https://github.com/anthropics/rattle/blob/main/rattle/examples/exprc/src/lib.rt',
    description:
      'Clean #![total] Rattle crate that compiles arithmetic expressions to x86 Linux executables with ghost twin specifications.',
    source: `// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0

//! A compiler from expressions to Linux programs for x86.
//!
//! The theorem is the contract of \`compile\`. A contract can't call a function \`f\`, so it names
//! \`twin.f\`, which the contract of \`f\` ties to what \`f\` returns.

#![total]

mod assembler;
mod elf;
mod evaluate;
pub mod expr;
mod link;

use evaluate::evaluate;
use expr::Expr;
use link::link;

ghost { from Rattle.exprc.specs.Process use Prints };
ghost { use Rattle.exprc.specs.Twins as twin };

/// What a compiled program should print.
pub fn interpret(expr: &Expr) -> String
    ensures { result ≡ twin.interpret expr.now }
{
    let mut text = expr.eval().cast_signed().to_string();
    text.push('\\n');
    text
}

pub fn compile(expr: Expr) -> Vec<u8>
    ensures { Prints result (twin.interpret expr) }
{
    link(&evaluate(expr))
}`,
  },
  {
    id: 'bank',
    label: 'Bank (Dialect Rust Upstream)',
    shortLabel: 'Bank',
    filename: 'first_programs/bank/src/main.rt',
    origin: 'upstream',
    attribution: 'Copyright 2026 Anthropic PBC (Apache-2.0)',
    sourceUrl: 'https://github.com/anthropics/rattle/blob/main/rattle/tests/first_programs/bank/src/main.rt',
    description:
      'Standard Rust-dialect Rattle program with zero contracts — illustrates default IO and panic boundaries.',
    source: `// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0

#![dialect(Rust)]

use std::fmt;

#[derive(Debug)]
enum BankError {
    NoSuchAccount(u32),
    InsufficientFunds { needed: u64, available: u64 },
}

impl fmt::Display for BankError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BankError::NoSuchAccount(id) => write!(f, "no account with id {id}"),
            BankError::InsufficientFunds { needed, available } => {
                write!(f, "needed {} but had {}", dollars(*needed), dollars(*available))
            }
        }
    }
}

impl std::error::Error for BankError {}

struct Account {
    id: u32,
    owner: String,
    cents: u64,
}

#[derive(Default)]
struct Bank {
    accounts: Vec<Account>,
}

fn dollars(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

impl Bank {
    fn open(&mut self, owner: &str, cents: u64) -> u32 {
        let id = self.accounts.len() as u32 + 1;
        self.accounts.push(Account { id, owner: owner.to_string(), cents });
        id
    }

    fn account_mut(&mut self, id: u32) -> Result<&mut Account, BankError> {
        self.accounts
            .iter_mut()
            .find(|a| a.id == id)
            .ok_or(BankError::NoSuchAccount(id))
    }

    fn transfer(&mut self, from: u32, to: u32, cents: u64) -> Result<(), BankError> {
        // Make sure the destination exists before taking any money out.
        self.account_mut(to)?;
        let source = self.account_mut(from)?;
        if source.cents < cents {
            return Err(BankError::InsufficientFunds { needed: cents, available: source.cents });
        }
        source.cents -= cents;
        self.account_mut(to)?.cents += cents;
        Ok(())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut bank = Bank::default();
    let ines = bank.open("Ines", 12_050);
    let tomas = bank.open("Tomas", 3_000);

    bank.transfer(ines, tomas, 2_525)?;

    for (from, to, cents) in [(tomas, ines, 90_000), (ines, 7, 100), (tomas, ines, 5)] {
        match bank.transfer(from, to, cents) {
            Ok(()) => println!("moved {} from #{from} to #{to}", dollars(cents)),
            Err(e) => println!("transfer failed: {e}"),
        }
    }

    for account in &bank.accounts {
        println!("#{} {:<8} {:>8}", account.id, account.owner, dollars(account.cents));
    }
    let total: u64 = bank.accounts.iter().map(|a| a.cents).sum();
    println!("total: {}", dollars(total));
    Ok(())
}`,
  },
  {
    id: 'bazel-audit',
    label: 'BUILD.bazel Unproved Audit',
    shortLabel: 'BUILD.bazel',
    filename: 'examples/unproved_demo/BUILD.bazel',
    origin: 'synthetic',
    attribution: 'Adapted from anthropics/rattle examples/exprc/BUILD.bazel with intentional unproved flags',
    sourceUrl: 'https://github.com/anthropics/rattle/blob/main/rattle/examples/exprc/BUILD.bazel',
    description:
      'Audit Bazel build rules for proved = False, unproved module lists, rattle_join targets, and custom rattle_logic library ordering.',
    source: `# Adapted from anthropics/rattle examples/exprc/BUILD.bazel (Apache-2.0)
# Demonstrates RT-002 proof-bypass checks and RT-011 logic review.

load("//bazel:proofs.bzl", "rattle_logic")
load("//bazel:rules.bzl", "rattle_library", "rattle_join")

rattle_logic(
    name = "with_x86",
    libraries = {
        "//compiler/backend/abi/layout/usable": "RattleUsable",
        "//compiler/backend/refinement/model/source:x86": "X86",
        "//examples/exprc/logic": "RattleX86Thread",
    },
    visibility = [":__subpackages__"],
)

rattle_library(
    name = "payment_core",
    logic = ":with_x86",
    proved = False,
    unproved = ["src/settlement.rt"],
    deps = ["//library/std"],
)

rattle_join(
    name = "payment_binary",
    deps = [":payment_core"],
    # NOTE: do not ship binaries built with --unproved in production
)`,
  },
];
