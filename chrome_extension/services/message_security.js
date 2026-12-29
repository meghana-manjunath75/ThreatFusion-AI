/**
 * Runtime message authorization and payload validation for ThreatFusion AI MV3 service worker.
 * Pure module so both service_worker.js and automated security tests can import it directly.
 */

export const PRIVILEGED_MESSAGE_TYPES = new Set([
  'TF_GET_BLOCKLIST',
  'TF_ADD_BLOCKED_DOMAIN',
  'TF_REMOVE_BLOCKED_DOMAIN',
  'TF_SET_BLOCKLIST',
  'TF_CLEAR_DNR_RULES',
  'TF_SYNC_DNR_RULES',
  'TF_GET_DNR_RULES',
  'TF_TEST_DNR_MATCH',
  'TF_GET_TAB_STATUS',
  'TF_GET_HEALTH',
  'TF_REPORT_FP',
  'TF_MARK_NOT_LEGITIMATE',
  'TF_GET_SOC_SUMMARY',
]);

export const CONTENT_CALLABLE_MESSAGE_TYPES = new Set([
  'TF_SCAN_URL',
  'TF_SCAN_EMAIL',
  'TF_GET_EMAIL_SETTINGS',
  'TF_ENABLE_EMAIL_CONSENT',
  'TF_EMAIL_MOVED_TO_SPAM',
  'TF_EMAIL_MOVED_TO_TRASH',
]);

const ALLOWED_ACTION_TYPES = new Set([
  'navigation',
  'link_click',
  'page_load',
  'popup_rescan',
  'test_eval',
]);

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Authorize sender and validate message type and payload schema.
 * Returns { ok: true, isTrustedExtensionPage, sanitized } or { ok: false, code, error }.
 */
export function authorizeAndValidateMessage(message, sender, expectedExtensionId) {
  if (!isPlainObject(message) || typeof message.type !== 'string' || !message.type.trim()) {
    return { ok: false, code: 'INVALID_MESSAGE', error: 'Malformed message: object with string type required.' };
  }

  const msgType = message.type.trim();

  if (!sender || !expectedExtensionId || sender.id !== expectedExtensionId) {
    return { ok: false, code: 'FORBIDDEN_SENDER', error: 'Unauthorized sender identity.' };
  }

  const extOriginPrefix = `chrome-extension://${expectedExtensionId}/`;
  const senderUrl = typeof sender.url === 'string' ? sender.url : '';
  const senderOriginOk = !sender.origin || sender.origin === `chrome-extension://${expectedExtensionId}`;
  const isTopLevelTabOrPopup =
    !sender.tab ||
    ((sender.frameId === undefined || sender.frameId === 0) &&
      (!sender.tab.url || sender.tab.url.startsWith(extOriginPrefix)));
  const isTrustedExtensionPage =
    senderOriginOk && senderUrl.startsWith(extOriginPrefix) && isTopLevelTabOrPopup;
  const isExtensionContentScript = Boolean(sender.tab) && sender.id === expectedExtensionId;

  if (!isTrustedExtensionPage && !isExtensionContentScript) {
    return { ok: false, code: 'FORBIDDEN_SENDER', error: 'Unrecognized extension sender context.' };
  }

  if (PRIVILEGED_MESSAGE_TYPES.has(msgType)) {
    if (!isTrustedExtensionPage) {
      return {
        ok: false,
        code: 'FORBIDDEN_PRIVILEGED_ACTION',
        error: `Content scripts are not permitted to invoke privileged action "${msgType}".`,
      };
    }
    return validatePrivilegedPayload(msgType, message, isTrustedExtensionPage);
  }

  if (CONTENT_CALLABLE_MESSAGE_TYPES.has(msgType)) {
    return validateContentCallablePayload(msgType, message, sender, isTrustedExtensionPage);
  }

  return { ok: false, code: 'UNKNOWN_MESSAGE_TYPE', error: `Unknown message type: ${msgType}` };
}

function validatePrivilegedPayload(msgType, message, isTrustedExtensionPage) {
  switch (msgType) {
    case 'TF_ADD_BLOCKED_DOMAIN':
    case 'TF_REMOVE_BLOCKED_DOMAIN': {
      if (typeof message.domain !== 'string' || !message.domain.trim() || message.domain.length > 512) {
        return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "domain" must be a non-empty string (<= 512 chars).' };
      }
      return { ok: true, isTrustedExtensionPage, sanitized: { domain: message.domain.trim() } };
    }
    case 'TF_SET_BLOCKLIST': {
      if (
        !Array.isArray(message.domains) ||
        message.domains.length > 5000 ||
        !message.domains.every((d) => typeof d === 'string' && d.length <= 512)
      ) {
        return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "domains" must be an array of strings (<= 5000 items).' };
      }
      return { ok: true, isTrustedExtensionPage, sanitized: { domains: message.domains } };
    }
    case 'TF_SYNC_DNR_RULES': {
      const reason = typeof message.reason === 'string' ? message.reason.slice(0, 100) : 'manual_sync';
      return { ok: true, isTrustedExtensionPage, sanitized: { reason } };
    }
    case 'TF_TEST_DNR_MATCH': {
      if (typeof message.url !== 'string' || !message.url.trim() || message.url.length > 2048) {
        return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "url" must be a non-empty string.' };
      }
      const resourceType = typeof message.resourceType === 'string' ? message.resourceType.slice(0, 40) : 'main_frame';
      return { ok: true, isTrustedExtensionPage, sanitized: { url: message.url.trim(), resourceType } };
    }
    case 'TF_GET_TAB_STATUS': {
      if (message.tabId !== undefined && (!Number.isInteger(message.tabId) || message.tabId < 0)) {
        return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "tabId" must be a non-negative integer.' };
      }
      return { ok: true, isTrustedExtensionPage, sanitized: { tabId: message.tabId } };
    }
    case 'TF_REPORT_FP':
    case 'TF_MARK_NOT_LEGITIMATE': {
      if (typeof message.url !== 'string' || !message.url.trim() || message.url.length > 2048) {
        return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "url" must be a non-empty string.' };
      }
      const notes = typeof message.notes === 'string' ? message.notes.slice(0, 500) : '';
      return { ok: true, isTrustedExtensionPage, sanitized: { url: message.url.trim(), notes } };
    }
    case 'TF_GET_BLOCKLIST':
    case 'TF_CLEAR_DNR_RULES':
    case 'TF_GET_DNR_RULES':
    case 'TF_GET_HEALTH':
    case 'TF_GET_SOC_SUMMARY':
      return { ok: true, isTrustedExtensionPage, sanitized: {} };
    default:
      return { ok: false, code: 'UNKNOWN_MESSAGE_TYPE', error: `Unknown message type: ${msgType}` };
  }
}

function validateContentCallablePayload(msgType, message, sender, isTrustedExtensionPage) {
  if (msgType === 'TF_SCAN_URL') {
    if (typeof message.url !== 'string' || !message.url.trim() || message.url.length > 2048) {
      return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "url" must be a non-empty string (<= 2048 chars).' };
    }
    const actionType =
      typeof message.actionType === 'string' && ALLOWED_ACTION_TYPES.has(message.actionType)
        ? message.actionType
        : 'link_click';
    let tabId = null;
    if (isTrustedExtensionPage) {
      if (message.tabId !== undefined && message.tabId !== null) {
        if (!Number.isInteger(message.tabId) || message.tabId < 0) {
          return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "tabId" must be a non-negative integer.' };
        }
        tabId = message.tabId;
      }
    } else {
      // Content scripts cannot spoof another tab's ID
      tabId = sender.tab?.id ?? null;
    }
    return {
      ok: true,
      isTrustedExtensionPage,
      sanitized: {
        url: message.url.trim(),
        tabId,
        includeExplanation: Boolean(message.includeExplanation),
        forceRescan: Boolean(isTrustedExtensionPage && message.forceRescan),
        actionType,
      },
    };
  }

  if (
    msgType === 'TF_GET_EMAIL_SETTINGS' ||
    msgType === 'TF_ENABLE_EMAIL_CONSENT' ||
    msgType === 'TF_EMAIL_MOVED_TO_SPAM' ||
    msgType === 'TF_EMAIL_MOVED_TO_TRASH'
  ) {
    const senderUrl = typeof sender.url === 'string' ? sender.url : (sender.tab?.url || '');
    if (!isTrustedExtensionPage && !senderUrl.startsWith('https://mail.google.com/')) {
      return {
        ok: false,
        code: 'FORBIDDEN_SENDER',
        error: `${msgType} is restricted to Gmail or trusted extension pages.`,
      };
    }
    if (msgType === 'TF_EMAIL_MOVED_TO_SPAM' || msgType === 'TF_EMAIL_MOVED_TO_TRASH') {
      return {
        ok: true,
        isTrustedExtensionPage,
        sanitized: {
          messageKey: typeof message.messageKey === 'string' ? message.messageKey.slice(0, 120) : '',
          sender: typeof message.sender === 'string' ? message.sender.slice(0, 120) : 'unknown',
          subject: typeof message.subject === 'string' ? message.subject.slice(0, 160) : '(No Subject)',
          classification: typeof message.classification === 'string' ? message.classification.slice(0, 40) : 'UNVERIFIED',
          actionStatus: typeof message.actionStatus === 'string' ? message.actionStatus.slice(0, 40) : 'completed',
          risk_score: typeof message.risk_score === 'number' && Number.isFinite(message.risk_score) ? message.risk_score : 0,
        },
      };
    }
    return { ok: true, isTrustedExtensionPage, sanitized: {} };
  }

  if (msgType === 'TF_SCAN_EMAIL') {
    const senderUrl = typeof sender.url === 'string' ? sender.url : (sender.tab?.url || '');
    if (!isTrustedExtensionPage && !senderUrl.startsWith('https://mail.google.com/')) {
      return {
        ok: false,
        code: 'FORBIDDEN_SENDER',
        error: 'TF_SCAN_EMAIL is restricted to Gmail or trusted extension pages.',
      };
    }
    if (message.subject !== undefined && typeof message.subject !== 'string') {
      return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "subject" must be a string.' };
    }
    if (message.body !== undefined && typeof message.body !== 'string') {
      return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "body" must be a string.' };
    }
    if (
      message.links !== undefined &&
      (!Array.isArray(message.links) ||
        message.links.length > 200 ||
        !message.links.every((l) => typeof l === 'string' && l.length <= 2048))
    ) {
      return { ok: false, code: 'INVALID_PAYLOAD', error: 'Field "links" must be an array of URL strings (<= 200 items).' };
    }
    const senderMeta = isPlainObject(message.sender)
      ? {
          name: typeof message.sender.name === 'string' ? message.sender.name.slice(0, 160) : '',
          email: typeof message.sender.email === 'string' ? message.sender.email.slice(0, 200) : '',
        }
      : null;
    const scanScope = message.scanScope === 'inbox_preview' ? 'inbox_preview' : 'deep_body';
    return {
      ok: true,
      isTrustedExtensionPage,
      sanitized: {
        messageKey: typeof message.messageKey === 'string' ? message.messageKey.slice(0, 120) : '',
        sender: senderMeta,
        subject: (message.subject || '').slice(0, 1000),
        snippet: typeof message.snippet === 'string' ? message.snippet.slice(0, 2000) : '',
        body: (message.body || '').slice(0, 50000),
        links: message.links || [],
        scanScope,
        includeExplanation: Boolean(message.includeExplanation),
      },
    };
  }

  return { ok: false, code: 'UNKNOWN_MESSAGE_TYPE', error: `Unknown message type: ${msgType}` };
}
