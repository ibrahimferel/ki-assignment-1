(() => {
  'use strict';

  // ------------------------------------------------------------------ setup
  const root = document.getElementById('signing');
  const documentsUrl = root.dataset.documentsUrl; // /signing/documents
  const verifyUrl = root.dataset.verifyUrl;       // /signing/verify
  const storageUrl = root.dataset.storageUrl;     // /storage/
  const loginUrl = root.dataset.loginUrl;
  const username = root.dataset.username;
  const maxFile = Number(root.dataset.maxFile) || 0;
  const $ = (id) => document.getElementById(id);

  const groups = $('documents-groups');
  const unsignedList = $('documents-unsigned');
  const signedList = $('documents-signed');
  const fileInput = $('verify-file');
  const dropzone = $('dropzone');
  const signDialog = $('sign-dialog');
  const passwordField = $('sign-password');
  const signSubmit = $('sign-submit');
  const signCancel = $('sign-cancel');

  // The server answers a wrong password and an unreadable PDF both with 422.
  // This fixed string is the only way to tell them apart. It is compared,
  // never shown.
  const WRONG_PASSWORD_ERROR = 'Password salah';

  // Fixed reason codes of the verify answer, mapped to our own text.
  const REASONS = {
    ok: 'The signature is valid.',
    digest_mismatch: 'The document content was changed after it was signed.',
    bad_signature: 'The signature does not match.',
    bad_format: 'The signature data is damaged.',
    unsupported_algorithm: 'The signature algorithm is not supported.',
    no_certificate: "The signer's certificate was not found.",
    not_covered: 'The document was changed after it was signed: the signature does not cover the whole file.',
    multiple_signatures: 'The document contains more than one signature.',
  };

  let documents = [];
  let documentsLoaded = false;
  let listTicket = 0;
  let verifyTicket = 0;
  let signTarget = null;   // the document in the sign dialog
  let signing = false;     // true while a sign request is in flight
  let lockedUntil = 0;     // 429 lock for the whole account, in memory only
  let lockTimer = null;
  let openerId = null;     // document whose Sign button opened the dialog
  let hasSigned = false;   // set after a successful signature in this page
  let chosenFile = null;   // the file last dropped or chosen for "Verify a PDF"
  let lastSigned = null;   // {id, name} of the copy made by the last signature

  // ---------------------------------------------------------------- helpers
  function csrfToken() {
    const input = document.querySelector('input[name="csrf_token"]');
    return input ? input.value : '';
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function say(text, isError = false, downloadId = null) {
    const box = $('signing-message');
    const link = $('signing-message-download');
    $('signing-message-text').textContent = text;
    box.hidden = !text;
    box.classList.toggle('error-notice', isError);
    link.hidden = downloadId === null;
    if (downloadId === null) link.removeAttribute('href');
    else link.href = downloadHref(downloadId);
    $('signing-message-verify').hidden = downloadId === null || !lastSigned;
  }

  // ------------------------------------------------------------------- tabs
  const tabs = { sign: $('tab-sign'), verify: $('tab-verify') };

  function showTab(name, focusTab = false) {
    Object.entries(tabs).forEach(([key, tab]) => {
      const on = key === name;
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      $(tab.getAttribute('aria-controls')).hidden = !on;
    });
    if (focusTab) tabs[name].focus();
    // The address remembers the tab, so a reload or a shared link opens it.
    if (window.location.hash !== `#${name}`) window.history.replaceState(null, '', `#${name}`);
  }

  Object.entries(tabs).forEach(([name, tab]) => {
    tab.addEventListener('click', () => showTab(name));
    tab.addEventListener('keydown', (event) => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      showTab(name === 'sign' ? 'verify' : 'sign', true);
    });
  });

  function formatSize(bytes) {
    if (!Number.isFinite(bytes)) return '';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1048576).toFixed(1)} MB`;
  }

  // UTC ISO 8601 ending in "Z", with or without microseconds.
  function formatDate(value) {
    if (!value) return '-';
    const time = Date.parse(String(value).replace(/(\.\d{3})\d+(?=Z$)/, '$1'));
    if (Number.isNaN(time)) return '-';
    return new Date(time).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }

  function downloadHref(id) {
    return `${storageUrl}${id}/download/AES`;
  }

  // ------------------------------------------------------------ API wrapper
  class ApiError extends Error {
    constructor(message, status, retryAfter = 0, serverError = '') {
      super(message);
      this.status = status;
      this.retryAfter = retryAfter;
      this.serverError = serverError;
    }
  }

  // Sends one request and never retries (a retried sign request could make a
  // second signed copy). `body` may be FormData or a plain object.
  async function api(url, { method = 'GET', body, messages = {} } = {}) {
    const options = { method, credentials: 'same-origin', headers: {} };
    if (method !== 'GET') options.headers['X-CSRFToken'] = csrfToken();
    if (body instanceof FormData) {
      options.body = body; // the browser sets the multipart Content-Type
    } else if (body !== undefined) {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(url, options);
    } catch (_) {
      throw new ApiError('Connection failed. Check your connection, then refresh the list before trying again.', 0);
    }
    // A login redirect is followed by fetch and ends as login HTML with 200.
    if (response.redirected || response.status === 401) {
      say('Your session has expired. Taking you to the login page...', true);
      window.setTimeout(() => window.location.assign(loginUrl), 800);
      throw new ApiError('Your session has expired. Log in again to continue.', 401);
    }
    const isJson = (response.headers.get('content-type') || '').includes('application/json');
    let data = null;
    if (isJson) {
      try { data = await response.json(); } catch (_) { data = null; }
    }
    if (!response.ok) {
      const retryAfter = Number.parseInt(response.headers.get('Retry-After') || '', 10) || 0;
      const serverError = data && typeof data.error === 'string' ? data.error : '';
      throw new ApiError(describe(response.status, isJson, messages), response.status, retryAfter, serverError);
    }
    if (data === null) throw new ApiError('The server sent an unexpected response. Refresh the page and try again.', response.status);
    return data;
  }

  function describe(status, isJson, messages) {
    // An HTML body on 400 is a CSRF failure, not a validation error.
    if (status === 400 && !isJson) return 'This page has expired. Reload the page and try again.';
    if (messages[status]) return messages[status];
    switch (status) {
      case 400: return 'The request could not be accepted. Check your input and try again.';
      case 404: return 'Document not found. It may have been deleted.';
      case 409: return 'This PDF already has a signature.';
      case 413: return 'The file is too large.';
      case 422: return 'The document could not be processed.';
      case 429: return 'Too many attempts. Wait before trying again.';
      default: return `Something went wrong on the server (${status}). Refresh the list before trying again.`;
    }
  }

  // ----------------------------------------------------------- document list
  function renderDocument(doc) {
    const item = el('li', `document-item${doc.signed ? ' is-signed' : ''}`);
    item.dataset.id = String(doc.id);
    const badge = el('span', 'pdf-badge', 'PDF');
    badge.setAttribute('aria-hidden', 'true');
    const meta = el('div', 'document-meta');
    meta.append(
      el('strong', 'document-name', doc.name),
      el('small', '', `${formatSize(doc.size)} · Added ${formatDate(doc.created_at)}`),
    );
    if (doc.signed && doc.signature) {
      meta.append(el('span', 'chip chip-signed', `✓ Signed by ${doc.signature.signer} · ${formatDate(doc.signature.signed_at)}`));
    } else {
      meta.append(el('span', 'chip chip-unsigned', 'Not signed'));
    }

    const actions = el('div', 'document-actions');
    if (doc.signed) {
      const verify = el('button', 'subtle-button', 'Verify');
      verify.type = 'button';
      verify.setAttribute('aria-label', `Verify ${doc.name}`);
      verify.addEventListener('click', () => verifyStored(doc, verify));
      const download = el('a', 'subtle-button', 'Download');
      download.href = downloadHref(doc.id);
      download.setAttribute('aria-label', `Download ${doc.name}`);
      actions.append(verify, download);
    } else {
      const sign = el('button', 'primary button small', 'Sign');
      sign.type = 'button';
      sign.setAttribute('aria-label', `Sign ${doc.name}`);
      sign.addEventListener('click', () => openSign(doc));
      actions.append(sign);
    }
    item.append(badge, meta, actions);
    return item;
  }

  async function loadDocuments() {
    const ticket = ++listTicket;
    const status = $('documents-status');
    status.hidden = false;
    status.textContent = 'Loading documents...';
    status.classList.remove('field-error');
    try {
      const data = await api(documentsUrl);
      if (ticket !== listTicket) return; // a newer load replaced this one
      documents = Array.isArray(data.documents) ? data.documents : [];
      documentsLoaded = true;
      const unsigned = documents.filter((doc) => !doc.signed);
      const signed = documents.filter((doc) => doc.signed);
      unsignedList.replaceChildren(...unsigned.map(renderDocument));
      signedList.replaceChildren(...signed.map(renderDocument));
      $('unsigned-count').textContent = String(unsigned.length);
      $('signed-count').textContent = String(signed.length);
      $('unsigned-empty').hidden = unsigned.length > 0;
      $('signed-empty').hidden = signed.length > 0;
      groups.hidden = documents.length === 0;
      $('documents-empty').hidden = documents.length > 0;
      status.textContent = `${documents.length} ${documents.length === 1 ? 'document' : 'documents'}: ${unsigned.length} to sign, ${signed.length} signed`;
      status.hidden = documents.length === 0;
    } catch (error) {
      if (ticket !== listTicket) return;
      status.textContent = `Could not load your documents. ${error.message}`;
      status.classList.add('field-error');
      // Keep an older list on screen, but never claim there are no documents.
      if (!documentsLoaded) $('documents-empty').hidden = true;
    }
  }

  // ----------------------------------------------------------------- signing
  // The API does not say whether the user already has a signing key. A signed
  // document of their own proves it; otherwise the note stays conditional.
  function knownToHaveKey() {
    return hasSigned || documents.some((doc) => doc.signature && doc.signature.signer === username);
  }

  function setSignError(text) {
    $('sign-error').textContent = text;
  }

  function updateLock() {
    window.clearInterval(lockTimer);
    lockTimer = null;
    const left = lockedUntil - Date.now();
    if (left <= 0) {
      signSubmit.disabled = signing;
      signSubmit.textContent = 'Sign PDF';
      return;
    }
    const tick = () => {
      const remaining = Math.ceil((lockedUntil - Date.now()) / 1000);
      if (remaining <= 0) {
        lockedUntil = 0;
        setSignError('');
        updateLock();
        return;
      }
      signSubmit.disabled = true;
      signSubmit.textContent = `Try again in ${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, '0')}`;
    };
    tick();
    lockTimer = window.setInterval(tick, 500);
  }

  function openSign(doc) {
    signTarget = doc;
    openerId = doc.id;
    $('sign-document').textContent = doc.name;
    $('sign-key-note').hidden = knownToHaveKey();
    $('sign-status').textContent = '';
    passwordField.value = '';
    setSignError(lockedUntil > Date.now() ? 'Too many wrong passwords. Signing is paused for a while.' : '');
    updateLock();
    signDialog.showModal();
    passwordField.focus();
  }

  function setSigning(on) {
    signing = on;
    passwordField.disabled = on;
    signSubmit.disabled = on;
    signCancel.disabled = on;
    $('sign-status').textContent = !on ? '' : (knownToHaveKey()
      ? 'Signing...'
      : 'Signing... If this is your first signature, your signing key is being created, which can take a few seconds.');
  }

  async function submitSign(event) {
    event.preventDefault();
    if (signing || lockedUntil > Date.now()) return;
    const target = signTarget;
    if (!passwordField.value) {
      setSignError('Enter your password.');
      passwordField.focus();
      return;
    }
    setSignError('');
    // The password goes straight into the request body and the field is
    // emptied at once; it is not kept in any variable of this page.
    const body = { password: passwordField.value };
    passwordField.value = '';
    setSigning(true);
    try {
      const request = api(`${documentsUrl}/${target.id}/sign`, {
        method: 'POST',
        body,
        messages: {
          400: 'The password was not accepted. Check it and try again.',
          404: 'Document not found. It may have been deleted.',
          409: 'This PDF already has a signature. To check it, upload it under "Verify a PDF".',
          413: 'The signed PDF would be larger than the file size limit.',
          422: 'This document cannot be signed. It may be damaged, encrypted, or already contain a signature field.',
        },
      });
      body.password = ''; // fetch has already serialised the body
      const data = await request;
      setSigning(false);
      hasSigned = true;
      openerId = null; // focus goes to the download link below, not the row
      signDialog.close();
      lastSigned = { id: data.signed_file_id, name: data.name };
      const keyText = data.key_created ? ' A signing key pair was created for your account.' : '';
      say(`Signed "${data.name}" on ${formatDate(data.signed_at)}.${keyText}`, false, data.signed_file_id);
      await loadDocuments();
      const link = $('signing-message-download');
      if (!link.hidden) link.focus();
    } catch (error) {
      setSigning(false);
      handleSignError(error);
    }
  }

  function handleSignError(error) {
    if (error.status === 422 && error.serverError === WRONG_PASSWORD_ERROR) {
      showSignProblem('Wrong password. Type your MedVault password again.');
      return;
    }
    if (error.status === 429) {
      lockedUntil = Date.now() + Math.max(1, error.retryAfter) * 1000;
      showSignProblem('Too many wrong passwords. Signing is paused for a while.');
      updateLock();
      return;
    }
    if ([404, 409, 413, 422].includes(error.status)) {
      if (signDialog.open) signDialog.close();
      say(error.message, true);
      loadDocuments();
      return;
    }
    // Network, CSRF, session and server errors. The server may already have
    // saved a signed copy, so refresh the list and let the user decide.
    showSignProblem(error.message);
    if (error.status === 0 || error.status >= 500) loadDocuments();
  }

  // Shows a message in the dialog, or in the banner if the dialog was closed.
  function showSignProblem(text) {
    if (!signDialog.open) { say(text, true); return; }
    setSignError(text);
    updateLock();
    passwordField.focus();
  }

  $('sign-form').addEventListener('submit', submitSign);
  signCancel.addEventListener('click', () => signDialog.close());
  // Escape must not hide a signature that is still being made.
  signDialog.addEventListener('cancel', (event) => { if (signing) event.preventDefault(); });
  signDialog.addEventListener('close', () => {
    passwordField.value = '';
    window.clearInterval(lockTimer);
    lockTimer = null;
    const row = groups.querySelector(`[data-id="${openerId}"] button`);
    if (row) row.focus();
  });

  // ------------------------------------------------------------ verification
  // Empties the result panel first, so an old "Valid" can never sit next to
  // the name of another file.
  function startResult(subject) {
    $('result-idle').hidden = true;
    $('result-body').hidden = true;
    $('result-loading').hidden = false;
    $('result-checks').replaceChildren();
    ['result-title', 'result-reason', 'result-signer', 'result-time'].forEach((id) => { $(id).textContent = ''; });
    $('result-subject').textContent = subject;
    $('result-subject').hidden = !subject;
    const status = $('result-status');
    status.textContent = 'Checking the signature...';
    status.className = 'visually-hidden';
    return ++verifyTicket;
  }

  function resetResult() {
    verifyTicket += 1; // an answer still on its way is now outdated
    dropzone.classList.remove('is-busy');
    $('result-idle').hidden = false;
    $('result-loading').hidden = true;
    $('result-body').hidden = true;
    $('result-subject').hidden = true;
    $('result-status').textContent = '';
    $('result-status').className = '';
  }

  function showResultError(text) {
    $('result-loading').hidden = true;
    $('result-body').hidden = true;
    const status = $('result-status');
    status.textContent = text;
    status.className = 'result-problem';
    $('result-heading').focus();
  }

  function checkRow(label, state, text) {
    const marks = { pass: '✓', fail: '✗', unknown: '?' };
    const words = { pass: 'Passed', fail: 'Failed', unknown: 'Unknown' };
    const item = el('li', `check-${state}`);
    const mark = el('span', 'check-mark', marks[state]);
    mark.setAttribute('aria-hidden', 'true');
    const head = el('div', 'check-head');
    head.append(mark, el('strong', '', label), el('span', 'check-word', words[state]));
    item.append(head, el('span', 'check-text', text));
    return item;
  }

  function showResult(data) {
    const checks = data.checks || {};
    const signer = data.signer || {};
    const valid = data.valid === true;
    const known = checks.signer_known === true;

    // `valid` alone decides the verdict. An unknown signer changes how a
    // valid result looks, never whether it is valid.
    let tone = 'invalid';
    let title = 'Not valid';
    if (valid) {
      tone = known ? 'valid' : 'caution';
      title = known ? 'Valid' : 'Valid, but unknown signer';
    }
    $('result-verdict').className = `verdict verdict-${tone}`;
    $('result-icon').textContent = { valid: '✓', caution: '!', invalid: '✗' }[tone];
    $('result-title').textContent = title;
    const reason = Object.prototype.hasOwnProperty.call(REASONS, data.reason)
      ? REASONS[data.reason] : 'The signature could not be confirmed.';
    $('result-reason').textContent = reason;

    let signerCheck;
    if (known) {
      signerCheck = checkRow('Signer', valid ? 'pass' : 'unknown', valid
        ? 'The key belongs to a MedVault account.'
        : 'The key belongs to a MedVault account, but the document is not valid.');
    } else if (checks.integrity) {
      signerCheck = checkRow('Signer', 'unknown', 'The key does not belong to a MedVault account.');
    } else {
      signerCheck = checkRow('Signer', 'unknown', 'Not checked, because the signature failed the integrity check.');
    }
    $('result-checks').replaceChildren(
      checkRow('Integrity', checks.integrity ? 'pass' : 'fail', checks.integrity
        ? 'The signed content matches the signature.'
        : 'The signature does not match the content.'),
      checkRow('Coverage', checks.coverage ? 'pass' : 'fail', checks.coverage
        ? 'One signature covers the whole file.'
        : 'The signature does not cover the whole file as it is now.'),
      signerCheck,
    );

    $('result-signer-label').textContent = valid ? 'Signer' : 'Signer of the signed part';
    // Without a good signature there is no signer to name at all.
    let who = checks.integrity ? 'Unknown signer' : 'Not available';
    if (known && signer.username) {
      who = signer.username;
    } else if (signer.common_name) {
      // The certificate name is whatever its maker typed in: not a username.
      who = `Unknown signer. Name written in the certificate (not verified): ${signer.common_name}`;
    }
    $('result-signer').textContent = who;
    $('result-time').textContent = data.signed_at
      ? `${formatDate(data.signed_at)} (clock of the signing computer, not a trusted timestamp)`
      : 'Not available';

    const status = $('result-status');
    status.textContent = `Result: ${title}.`;
    status.className = 'visually-hidden';
    $('result-loading').hidden = true;
    $('result-body').hidden = false;
    $('result-heading').focus({ preventScroll: true });
    // On a narrow screen the result sits below the drop zone: bring it into view.
    $('result-panel').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  async function runVerify(subject, url, options, button) {
    const ticket = startResult(subject);
    if (button) button.disabled = true;
    dropzone.classList.add('is-busy');
    try {
      const data = await api(url, options);
      if (ticket === verifyTicket) showResult(data);
    } catch (error) {
      if (ticket === verifyTicket) showResultError(error.message);
      if (error.status === 404) loadDocuments();
    } finally {
      if (button) button.disabled = false;
      if (ticket === verifyTicket) dropzone.classList.remove('is-busy');
    }
  }

  const VERIFY_MESSAGES = {
    400: 'Choose exactly one PDF file that is not empty.',
    404: 'Document not found. It may have been deleted.',
    413: 'The file is larger than the size limit.',
    422: 'No signature found, or the file cannot be read.',
  };

  function verifyStored(doc, button) {
    showTab('verify');
    clearChosen();
    return runVerify(`Saved document: ${doc.name}`, `${documentsUrl}/${doc.id}/verify`,
      { messages: VERIFY_MESSAGES }, button);
  }

  // ------------------------------------------------------ upload (drop zone)
  function clearChosen() {
    chosenFile = null;
    fileInput.value = '';
    $('verify-chosen').hidden = true;
  }

  function isPdf(file) {
    return file.type === 'application/pdf' || /\.pdf$/i.test(file.name);
  }

  // Checking a file saves nothing, so it starts as soon as a file is chosen.
  function verifyFile(file) {
    chosenFile = file;
    $('verify-chosen-name').textContent = file.name;
    $('verify-chosen-size').textContent = formatSize(file.size);
    $('verify-chosen').hidden = false;
    const subject = `Uploaded file: ${file.name}`;
    const problem = file.size === 0 ? 'The file is empty.'
      : !isPdf(file) ? 'This is not a PDF. Choose a file ending in .pdf.'
        : (maxFile && file.size > maxFile) ? 'The file is larger than the size limit.' : '';
    if (problem) {
      startResult(subject);
      dropzone.classList.remove('is-busy');
      showResultError(problem);
      return;
    }
    const form = new FormData();
    form.append('file', file);
    runVerify(subject, verifyUrl, { method: 'POST', body: form, messages: VERIFY_MESSAGES }, $('verify-again'));
  }

  function takeFiles(files) {
    if (!files || files.length === 0) return;
    if (files.length > 1) {
      clearChosen();
      startResult('');
      dropzone.classList.remove('is-busy');
      showResultError('Drop one PDF at a time.');
      return;
    }
    verifyFile(files[0]);
  }

  if (maxFile) $('verify-limit').textContent = `PDF only · up to ${formatSize(maxFile)} · nothing is saved`;

  fileInput.addEventListener('change', () => {
    if (fileInput.files.length === 0) return; // the chooser was cancelled
    takeFiles(fileInput.files);
  });
  $('verify-again').addEventListener('click', () => { if (chosenFile) verifyFile(chosenFile); });
  $('verify-form').addEventListener('submit', (event) => event.preventDefault());

  let dragDepth = 0; // dragenter/leave also fire for the zone's children
  dropzone.addEventListener('dragenter', (event) => {
    event.preventDefault();
    dragDepth += 1;
    dropzone.classList.add('is-dragover');
  });
  dropzone.addEventListener('dragover', (event) => {
    event.preventDefault();
    event.dataTransfer.dropEffect = 'copy';
  });
  dropzone.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) dropzone.classList.remove('is-dragover');
  });
  dropzone.addEventListener('drop', (event) => {
    event.preventDefault();
    dragDepth = 0;
    dropzone.classList.remove('is-dragover');
    takeFiles(event.dataTransfer.files);
  });
  // A file dropped next to the zone must not make the browser open it and
  // leave the page.
  ['dragover', 'drop'].forEach((type) => window.addEventListener(type, (event) => {
    if (!dropzone.contains(event.target)) event.preventDefault();
  }));

  $('signing-message-verify').addEventListener('click', () => {
    if (lastSigned) verifyStored(lastSigned, $('signing-message-verify'));
  });

  // -------------------------------------------------------------------- start
  $('refresh-documents').addEventListener('click', () => loadDocuments());
  window.addEventListener('pageshow', (event) => {
    // A page restored by the back button must not keep a typed password.
    if (event.persisted) {
      passwordField.value = '';
      loadDocuments();
    }
  });
  showTab(window.location.hash === '#verify' ? 'verify' : 'sign');
  loadDocuments();
})();
