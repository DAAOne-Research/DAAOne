let initialization;

export function loadMclWasm() {
  initialization ??= initialize();
  return initialization;
}

async function initialize() {
  const { default: mcl } = await import('mcl-wasm');
  await mcl.init(mcl.BLS12_381);
  mcl.setETHserialization(true);
  mcl.verifyOrderG1(true);
  mcl.verifyOrderG2(true);
  return mcl;
}
