// One-time handoff of extracted Gmail email from extension storage into the local dashboard tab
chrome.storage.local.get("merlin_ext_draft", ({ merlin_ext_draft }) => {
  if (!merlin_ext_draft?.text) return;
  const fresh = Date.now() - Number(merlin_ext_draft.ts || 0) < 120_000;
  chrome.storage.local.remove("merlin_ext_draft");
  if (!fresh) return;
  try {
    sessionStorage.setItem("merlin_ext_draft", String(merlin_ext_draft.text));
    window.dispatchEvent(new Event("merlin-ext-draft"));
  } catch {
    // Ignore storage quota errors
  }
});
