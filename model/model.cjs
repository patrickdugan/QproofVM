"use strict";

function step(state, instruction) {
  if (!Number.isInteger(state) || state < 0 || state > 255 ||
      !instruction || !Number.isInteger(instruction.arg) ||
      instruction.arg < 0 || instruction.arg > 255) throw Error("bad state/instruction");
  if (instruction.op === "add") return (state + instruction.arg) & 255;
  if (instruction.op === "xor") return state ^ instruction.arg;
  throw Error("unknown opcode");
}

function traceValid(initial, program, trace, claimedFinal) {
  if (!Number.isInteger(initial) || initial < 0 || initial > 255 ||
      !Array.isArray(program) || !Array.isArray(trace) ||
      trace.length !== program.length + 1 || trace[0] !== initial ||
      trace[trace.length - 1] !== claimedFinal) return false;
  try {
    return program.every((ins, i) => step(trace[i], ins) === trace[i + 1]);
  } catch (_) { return false; }
}

function classify(e) {
  // Verified-input abstraction. Every flag is the result of a separate
  // verification obligation, not a field trusted from a network peer.
  if (e.completeView !== true || e.finalView !== true) return "UNKNOWN_CHAIN";
  if (e.spent === false) return "LIVE";
  if (e.spent !== true) return "UNKNOWN_CHAIN";
  if (e.bundleAvailable !== true) return "UNAVAILABLE_SPEND";
  if (e.anchorValid !== true || e.intentValid !== true ||
      e.scopeValid !== true || e.standingValid !== true ||
      e.pqValid !== true || e.successorValid !== true ||
      e.traceValid !== true) return "REJECTED_SPEND";
  return "ACCEPTED_SUCCESSOR";
}

function enrollment(anchorHeight, depth, cutoffHeight, compromiseHeight) {
  if (![anchorHeight, depth, cutoffHeight, compromiseHeight].every(Number.isSafeInteger) ||
      anchorHeight < 0 || depth < 1 || cutoffHeight < 0 || compromiseHeight < 0)
    throw Error("invalid heights");
  const settled = anchorHeight + depth - 1;
  if (!Number.isSafeInteger(settled)) throw Error("height overflow");
  return { policyAccepts: settled < cutoffHeight,
           beforeCompromise: settled < compromiseHeight };
}

function sameWitnessRedirect({checksOutputs, eccGate, eccBroken, witnessPublic}) {
  // A narrowly scoped semantic model: the original hash witness remains valid,
  // two otherwise-valid spending transactions differ only in payout, and an
  // output-binding ECC signature (when present) can be replaced iff ECC breaks.
  // This is not a Bitcoin Script interpreter or a general impossibility theorem.
  if (!witnessPublic || checksOutputs) return false;
  return !eccGate || eccBroken;
}

module.exports={step,traceValid,classify,enrollment,sameWitnessRedirect};
