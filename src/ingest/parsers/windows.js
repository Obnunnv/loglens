import { cleanString, isPlainObject, normalizeIp, toInt } from '../../util.js';
import { finalizeEvent, inferEventType, normalizeGenericRecord, pickRaw, pickScalar, parsePort } from '../normalize.js';
import { streamLines } from '../lines.js';

const LOGON_TYPES = {
  0: 'System', 2: 'Interactive', 3: 'Network', 4: 'Batch', 5: 'Service', 7: 'Unlock', 8: 'NetworkCleartext',
  9: 'NewCredentials', 10: 'RemoteInteractive', 11: 'CachedInteractive', 12: 'CachedRemoteInteractive', 13: 'CachedUnlock',
};

const PRIVILEGED_GROUPS = new Set([
  'administrators', 'domain admins', 'enterprise admins', 'schema admins', 'admin', 'sudo', 'wheel', 'root',
  'docker', 'lxd', 'shadow', 'backup operators', 'account operators', 'server operators', 'hyper-v administrators',
  'remote management users', 'remote desktop users',
]);

const PROP_NAMES = {
  4624: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TargetUserSid', 'TargetUserName', 'TargetDomainName', 'TargetLogonId', 'LogonType', 'LogonProcessName', 'AuthenticationPackageName', 'WorkstationName', 'LogonGuid', 'TransmittedServices', 'LmPackageName', 'KeyLength', 'ProcessId', 'ProcessName', 'IpAddress', 'IpPort', 'ImpersonationLevel', 'RestrictedAdminMode', 'TargetOutboundUserName', 'TargetOutboundDomainName', 'VirtualAccount', 'TargetLinkedLogonId', 'ElevatedToken'],
  4625: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TargetUserSid', 'TargetUserName', 'TargetDomainName', 'Status', 'FailureReason', 'SubStatus', 'LogonType', 'LogonProcessName', 'AuthenticationPackageName', 'WorkstationName', 'TransmittedServices', 'LmPackageName', 'KeyLength', 'ProcessId', 'ProcessName', 'IpAddress', 'IpPort'],
  4672: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'PrivilegeList'],
  4688: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'NewProcessId', 'NewProcessName', 'TokenElevationType', 'ProcessId', 'CommandLine', 'TargetUserSid', 'TargetUserName', 'TargetDomainName', 'ParentProcessName', 'MandatoryLabel'],
  4689: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'Status', 'ProcessId', 'ProcessName'],
  4648: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'LogonGuid', 'TargetUserName', 'TargetDomainName', 'TargetLogonGuid', 'TargetServerName', 'TargetInfo', 'ProcessId', 'ProcessName', 'IpAddress', 'IpPort'],
  4720: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'SamAccountName', 'DisplayName', 'UserPrincipalName', 'HomeDirectory', 'HomePath', 'ScriptPath', 'ProfilePath', 'UserWorkstations', 'PasswordLastSet', 'AccountExpires', 'PrimaryGroupId', 'AllowedToDelegateTo', 'OldUacValue', 'NewUacValue', 'UserAccountControl', 'UserParameters', 'SidHistory', 'LogonHours'],
  4722: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4723: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4724: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4725: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4726: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4728: ['MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4729: ['MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4732: ['MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4733: ['MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4738: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'SamAccountName', 'DisplayName', 'UserPrincipalName', 'HomeDirectory', 'HomePath', 'ScriptPath', 'ProfilePath', 'UserWorkstations', 'PasswordLastSet', 'AccountExpires', 'PrimaryGroupId', 'AllowedToDelegateTo', 'OldUacValue', 'NewUacValue', 'UserAccountControl', 'UserParameters', 'SidHistory', 'LogonHours'],
  4740: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4756: ['MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4757: ['MemberName', 'MemberSid', 'TargetUserName', 'TargetDomainName', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4767: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4768: ['TargetUserName', 'TargetDomainName', 'TargetSid', 'ServiceName', 'ServiceSid', 'TicketOptions', 'Status', 'TicketEncryptionType', 'PreAuthType', 'IpAddress', 'IpPort', 'CertIssuerName', 'CertSerialNumber', 'CertThumbprint'],
  4769: ['TargetUserName', 'TargetDomainName', 'ServiceName', 'ServiceSid', 'TicketOptions', 'Status', 'TicketEncryptionType', 'IpAddress', 'IpPort'],
  4771: ['TargetUserName', 'TargetSid', 'ServiceName', 'TicketOptions', 'Status', 'TicketEncryptionType', 'PreAuthType', 'IpAddress', 'IpPort'],
  4776: ['PackageName', 'TargetUserName', 'Workstation', 'Status'],
  1102: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId'],
  4697: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'ServiceName', 'ServiceFileName', 'ServiceType', 'ServiceStartType', 'ServiceAccount', 'ServiceSid', 'ServiceStartArguments'],
  4698: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TaskName', 'TaskContent'],
  4699: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TaskName', 'TaskContent'],
  4702: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'TaskName', 'TaskContent'],
  4719: ['SubjectUserSid', 'SubjectUserName', 'SubjectDomainName', 'SubjectLogonId', 'CategoryId', 'SubcategoryId', 'SubcategoryGuid', 'AuditPolicyChanges', 'ObjectServer', 'ObjectType', 'ObjectId'],
  5156: ['ProcessId', 'Application', 'Direction', 'SourceAddress', 'SourcePort', 'DestAddress', 'DestPort', 'Protocol', 'FilterRTID', 'LayerName', 'LayerRTID'],
  5157: ['ProcessId', 'Application', 'Direction', 'SourceAddress', 'SourcePort', 'DestAddress', 'DestPort', 'Protocol', 'FilterRTID', 'LayerName', 'LayerRTID'],
  7045: ['ServiceName', 'ImagePath', 'ServiceType', 'StartType', 'AccountName'],
  7036: ['param1', 'param2'],
  7040: ['ServiceName', 'StartTypeOld', 'StartTypeNew'],
};

const ALL_DATA_NAMES = new Set();
for (const names of Object.values(PROP_NAMES)) for (const n of names) ALL_DATA_NAMES.add(n.toLowerCase());
for (const n of ['TargetUserName', 'SubjectUserName', 'IpAddress', 'IpPort', 'LogonType', 'CommandLine', 'NewProcessName', 'ParentProcessName', 'ServiceName', 'ImagePath', 'StartType', 'AccountName', 'WorkstationName', 'FailureReason', 'Status', 'SubStatus', 'PrivilegeList', 'MemberName', 'TargetDomainName', 'SubjectDomainName', 'LogonId', 'TargetLogonId', 'SourceAddress', 'DestAddress', 'SourcePort', 'DestPort', 'Application', 'TaskName', 'TaskContent', 'param1', 'param2']) {
  ALL_DATA_NAMES.add(n.toLowerCase());
}

function decodeXmlEntities(s) {
  return String(s ?? '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const cp = Number.parseInt(hex, 16);
      try { return String.fromCodePoint(cp); } catch { return ''; }
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const cp = Number.parseInt(dec, 10);
      try { return String.fromCodePoint(cp); } catch { return ''; }
    })
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseAttrs(attrText) {
  const attrs = {};
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*("([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(attrText)) !== null) attrs[m[1]] = decodeXmlEntities(m[3] ?? m[4] ?? '');
  return attrs;
}

function getTag(xml, tag) {
  const m = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`).exec(xml);
  return m ? decodeXmlEntities(m[1]).trim() : null;
}

function getAttrTag(xml, tag, attr) {
  const m = new RegExp(`<${tag}\\b([^>]*)>`).exec(xml);
  if (!m) return null;
  const attrs = parseAttrs(m[1]);
  return attrs[attr] !== undefined ? attrs[attr] : null;
}

function parseEventDataBlock(block) {
  const data = {};
  let positional = 0;
  const re = /<Data\b([^>]*?)(?:\/>|>([\s\S]*?)<\/Data>)/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    const attrs = parseAttrs(m[1] || '');
    const name = attrs.Name || `Data_${positional}`;
    data[name] = m[2] !== undefined ? decodeXmlEntities(m[2]).trim() : '';
    positional++;
  }
  return data;
}

function parseUserDataBlock(block) {
  const data = {};
  const re = /<([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]*)<\/\1>/g;
  let m;
  while ((m = re.exec(block)) !== null) {
    const val = decodeXmlEntities(m[2]).trim();
    if (val) data[m[1]] = val;
  }
  return data;
}

function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Split an XML export into <Event> blocks, surfacing stray/unclosed Event fragments as malformed. */
export function* splitXmlEvents(xmlText) {
  const re = /<Event\b[^>]*>[\s\S]*?<\/Event>/g;
  let m;
  let last = 0;
  let matched = 0;
  while ((m = re.exec(xmlText)) !== null) {
    const gap = xmlText.slice(last, m.index);
    if (/<Event\b/.test(gap)) {
      const start = gap.search(/<Event\b/);
      yield { malformed: true, raw: gap.slice(start).trim().slice(0, 4096), error: 'Unclosed or malformed <Event> element.', lineNumber: lineAt(xmlText, last + start) };
    }
    yield { xml: m[0], lineNumber: lineAt(xmlText, m.index) };
    last = re.lastIndex;
    matched++;
  }
  const tail = xmlText.slice(last);
  if (/<Event\b/.test(tail)) {
    const start = tail.search(/<Event\b/);
    yield { malformed: true, raw: tail.slice(start).trim().slice(0, 4096), error: 'Unclosed or malformed <Event> element.', lineNumber: lineAt(xmlText, last + start) };
  }
  if (!matched && !/<Event\b/.test(xmlText)) {
    throw new Error('No <Event> elements found in XML export. Expected Windows Event Log XML (wevtutil qe /f:xml or Event Viewer "Save Selected Events as XML").');
  }
}

function getData(data, names) {
  if (!data) return null;
  for (const name of names) {
    if (Object.prototype.hasOwnProperty.call(data, name)) {
      const v = data[name];
      if (v !== null && v !== undefined && String(v).trim() !== '' && String(v).trim() !== '-') return String(v).trim();
    }
  }
  const lower = new Map();
  for (const [k, v] of Object.entries(data)) lower.set(k.toLowerCase(), v);
  for (const name of names) {
    const v = lower.get(name.toLowerCase());
    if (v !== null && v !== undefined && String(v).trim() !== '' && String(v).trim() !== '-') return String(v).trim();
  }
  return null;
}

function logonTypeName(value) {
  if (value === null || value === undefined) return null;
  return LOGON_TYPES[String(value)] || null;
}

function isPrivGroup(name) {
  if (!name) return false;
  const low = String(name).trim().toLowerCase();
  return PRIVILEGED_GROUPS.has(low) || [...PRIVILEGED_GROUPS].some((g) => low.endsWith(`\\${g}`));
}

function buildWindowsEvent(meta, data) {
  const eventIdNum = Number.parseInt(String(meta.eventId), 10);
  const eventId = String(meta.eventId);
  const subjectUser = getData(data, ['SubjectUserName']);
  const targetUser = getData(data, ['TargetUserName', 'MemberName']);
  const subjectDomain = getData(data, ['SubjectDomainName']);
  const targetDomain = getData(data, ['TargetDomainName']);
  const ip = normalizeIp(getData(data, ['IpAddress', 'SourceAddress', 'SourceIp', 'ClientAddress', 'Address']));
  const ipPort = parsePort(getData(data, ['IpPort', 'SourcePort']));
  const logonType = getData(data, ['LogonType']);
  const subjectLogonId = getData(data, ['SubjectLogonId', 'LogonId']);
  const targetLogonId = getData(data, ['TargetLogonId']);
  const workstation = getData(data, ['WorkstationName']);
  const processName = getData(data, ['NewProcessName', 'ProcessName', 'Application', 'ImagePath']);
  const command = getData(data, ['CommandLine', 'ImagePath', 'ServiceFileName', 'TaskContent']);
  const serviceName = getData(data, ['ServiceName', 'param1']);
  const renderedMessage = meta.message ? cleanString(meta.message, 8192) : null;

  const base = {
    source_type: 'windows_event',
    timestamp: meta.timestampValue,
    timestamp_raw: String(meta.timestampRaw ?? meta.timestampValue),
    source: meta.channel || 'Windows Event Log',
    hostname: meta.computer || null,
    event_id: eventId,
    message: renderedMessage,
    fields: {
      ...data,
      provider: meta.provider || null,
      channel: meta.channel || null,
      record_id: meta.recordId || null,
      level: meta.level || null,
      task: meta.task || null,
      keywords: meta.keywords || null,
    },
  };
  const mk = (overrides) => {
    const merged = { ...base, ...overrides };
    if (!merged.message) merged.message = `${meta.provider || 'Windows'} event ${eventId}${overrides.action ? ` (${overrides.action})` : ''}`;
    return merged;
  };

  switch (eventIdNum) {
    case 4624: {
      const user = targetUser || subjectUser;
      const ltName = logonTypeName(logonType);
      return mk({
        action: 'windows_logon_success', event_type: 'authentication', outcome: 'success', severity: 'info',
        username: user, actor: subjectUser, source_ip: ip, source_port: ipPort, logon_type: logonType,
        process_name: processName,
        message: renderedMessage || `Successful logon (type ${logonType || '?'}${ltName ? ` – ${ltName}` : ''}) for '${user || 'unknown'}'${ip ? ` from ${ip}` : ''} on ${meta.computer || 'unknown host'}`,
        fields: { ...base.fields, logon_type_name: ltName, target_logon_id: targetLogonId, logon_id: subjectLogonId, auth_package: getData(data, ['AuthenticationPackageName']), logon_process: getData(data, ['LogonProcessName']), workstation, elevated_token: getData(data, ['ElevatedToken']), target_domain: targetDomain, subject_domain: subjectDomain },
      });
    }
    case 4625: {
      const ltName = logonTypeName(logonType);
      return mk({
        action: 'windows_logon_failed', event_type: 'authentication', outcome: 'failure', severity: 'medium',
        username: targetUser || subjectUser, actor: subjectUser, source_ip: ip, source_port: ipPort, logon_type: logonType,
        process_name: processName,
        message: renderedMessage || `Failed logon (type ${logonType || '?'}${ltName ? ` – ${ltName}` : ''}) for '${targetUser || subjectUser || 'unknown'}'${ip ? ` from ${ip}` : ''} on ${meta.computer || 'unknown host'}`,
        fields: { ...base.fields, logon_type_name: ltName, failure_reason: getData(data, ['FailureReason']), status: getData(data, ['Status']), sub_status: getData(data, ['SubStatus']), auth_package: getData(data, ['AuthenticationPackageName']), workstation, logon_process: getData(data, ['LogonProcessName']), target_domain: targetDomain },
      });
    }
    case 4634:
    case 4647:
      return mk({ action: 'windows_logoff', event_type: 'authentication', outcome: 'info', severity: 'info', username: targetUser || subjectUser, actor: subjectUser, logon_type: logonType, message: renderedMessage || `Logoff for '${targetUser || subjectUser || 'unknown'}' on ${meta.computer || 'unknown host'}` });
    case 4672:
      return mk({
        action: 'windows_special_privileges', event_type: 'privilege', outcome: 'success', severity: 'low',
        username: subjectUser, actor: subjectUser,
        message: renderedMessage || `Special privileges assigned to new logon for '${subjectUser || 'unknown'}' (logon ID ${subjectLogonId || 'unknown'})`,
        fields: { ...base.fields, logon_id: subjectLogonId, privileges: getData(data, ['PrivilegeList']), subject_domain: subjectDomain },
      });
    case 4688: {
      const creator = subjectUser;
      const newProcess = getData(data, ['NewProcessName']);
      const cmd = getData(data, ['CommandLine']);
      return mk({
        action: 'windows_process_created', event_type: 'process', outcome: 'success', severity: 'info',
        username: creator, actor: creator, process_name: newProcess || processName, command: cmd,
        message: renderedMessage || `Process created on ${meta.computer || 'unknown host'}: ${newProcess || 'unknown'}${cmd ? ` — ${cmd.slice(0, 300)}` : ''}`,
        fields: { ...base.fields, parent_process_name: getData(data, ['ParentProcessName']), new_process_id: getData(data, ['NewProcessId']), process_id: getData(data, ['ProcessId']), target_user: getData(data, ['TargetUserName']), token_elevation_type: getData(data, ['TokenElevationType']) },
      });
    }
    case 4689:
      return mk({ action: 'windows_process_terminated', event_type: 'process', outcome: 'success', severity: 'info', username: subjectUser, actor: subjectUser, process_name: getData(data, ['ProcessName']), message: renderedMessage || `Process terminated: ${getData(data, ['ProcessName']) || 'unknown'}` });
    case 4648:
      return mk({
        action: 'windows_explicit_credentials', event_type: 'authentication', outcome: 'attempt', severity: 'medium',
        username: targetUser, actor: subjectUser, source_ip: ip, source_port: ipPort, process_name: processName,
        message: renderedMessage || `Explicit credentials used by '${subjectUser || 'unknown'}' for '${targetUser || 'unknown'}'${getData(data, ['TargetServerName']) ? ` to ${getData(data, ['TargetServerName'])}` : ''}`,
        fields: { ...base.fields, target_server: getData(data, ['TargetServerName']), target_domain: targetDomain, logon_guid: getData(data, ['LogonGuid']) },
      });
    case 4720:
      return mk({
        action: 'windows_account_created', event_type: 'account', outcome: 'success', severity: 'medium',
        username: targetUser || getData(data, ['SamAccountName']), actor: subjectUser, target_user: targetUser || getData(data, ['SamAccountName']),
        message: renderedMessage || `User account '${targetUser || getData(data, ['SamAccountName']) || 'unknown'}' created by '${subjectUser || 'unknown'}' on ${meta.computer || 'unknown host'}`,
        fields: { ...base.fields, sam_account_name: getData(data, ['SamAccountName']), display_name: getData(data, ['DisplayName']), upn: getData(data, ['UserPrincipalName']), primary_group_id: getData(data, ['PrimaryGroupId']), target_domain: targetDomain, subject_domain: subjectDomain },
      });
    case 4722:
      return mk({ action: 'windows_account_enabled', event_type: 'account', outcome: 'success', severity: 'medium', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `User account '${targetUser || 'unknown'}' enabled by '${subjectUser || 'unknown'}'` });
    case 4723:
      return mk({ action: 'windows_password_change_attempt', event_type: 'account', outcome: 'attempt', severity: 'low', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `Password change attempted for '${targetUser || 'unknown'}' by '${subjectUser || 'unknown'}'` });
    case 4724:
      return mk({ action: 'windows_password_reset', event_type: 'account', outcome: 'success', severity: 'medium', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `Password reset for '${targetUser || 'unknown'}' by '${subjectUser || 'unknown'}'` });
    case 4725:
      return mk({ action: 'windows_account_disabled', event_type: 'account', outcome: 'success', severity: 'medium', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `User account '${targetUser || 'unknown'}' disabled by '${subjectUser || 'unknown'}'` });
    case 4726:
      return mk({ action: 'windows_account_deleted', event_type: 'account', outcome: 'success', severity: 'medium', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `User account '${targetUser || 'unknown'}' deleted by '${subjectUser || 'unknown'}'` });
    case 4728:
    case 4732:
    case 4756: {
      const group = targetUser;
      const member = getData(data, ['MemberName', 'MemberUserName']);
      const privileged = isPrivGroup(group);
      return mk({
        action: 'windows_group_member_added', event_type: 'privilege', outcome: 'success', severity: privileged ? 'high' : 'medium',
        username: member, actor: subjectUser, target_user: group,
        message: renderedMessage || `Member '${member || 'unknown'}' added to group '${group || 'unknown'}' by '${subjectUser || 'unknown'}'`,
        fields: { ...base.fields, group_name: group, member_sid: getData(data, ['MemberSid']), target_domain: targetDomain, subject_domain: subjectDomain, privileged_group: privileged },
      });
    }
    case 4729:
    case 4733:
    case 4757: {
      const group = targetUser;
      const member = getData(data, ['MemberName', 'MemberUserName']);
      return mk({
        action: 'windows_group_member_removed', event_type: 'privilege', outcome: 'success', severity: isPrivGroup(group) ? 'high' : 'medium',
        username: member, actor: subjectUser, target_user: group,
        message: renderedMessage || `Member '${member || 'unknown'}' removed from group '${group || 'unknown'}' by '${subjectUser || 'unknown'}'`,
        fields: { ...base.fields, group_name: group, member_sid: getData(data, ['MemberSid']) },
      });
    }
    case 4738:
      return mk({ action: 'windows_account_changed', event_type: 'account', outcome: 'success', severity: 'medium', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `User account '${targetUser || 'unknown'}' was changed by '${subjectUser || 'unknown'}'` });
    case 4740:
      return mk({ action: 'windows_account_locked', event_type: 'account', outcome: 'failure', severity: 'medium', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `User account '${targetUser || 'unknown'}' was locked out${getData(data, ['CallerComputerName']) ? ` (caller ${getData(data, ['CallerComputerName'])})` : ''}`, fields: { ...base.fields, caller_computer: getData(data, ['CallerComputerName']) } });
    case 4767:
      return mk({ action: 'windows_account_unlocked', event_type: 'account', outcome: 'success', severity: 'low', username: targetUser, actor: subjectUser, target_user: targetUser, message: renderedMessage || `User account '${targetUser || 'unknown'}' was unlocked by '${subjectUser || 'unknown'}'` });
    case 4768:
      return mk({ action: 'windows_kerberos_tgt', event_type: 'authentication', outcome: 'success', severity: 'info', username: targetUser, actor: subjectUser, source_ip: ip, source_port: ipPort, message: renderedMessage || `Kerberos TGT issued for '${targetUser || 'unknown'}'${ip ? ` from ${ip}` : ''}`, fields: { ...base.fields, service_name: getData(data, ['ServiceName']), status: getData(data, ['Status']), encryption_type: getData(data, ['TicketEncryptionType']) } });
    case 4769:
      return mk({ action: 'windows_kerberos_service_ticket', event_type: 'authentication', outcome: 'success', severity: 'info', username: targetUser, actor: subjectUser, source_ip: ip, source_port: ipPort, message: renderedMessage || `Kerberos service ticket requested by '${targetUser || 'unknown'}' for ${getData(data, ['ServiceName']) || 'unknown service'}${ip ? ` from ${ip}` : ''}`, fields: { ...base.fields, service_name: getData(data, ['ServiceName']), status: getData(data, ['Status']), encryption_type: getData(data, ['TicketEncryptionType']) } });
    case 4771:
      return mk({ action: 'windows_kerberos_preauth_failed', event_type: 'authentication', outcome: 'failure', severity: 'medium', username: targetUser, source_ip: ip, source_port: ipPort, message: renderedMessage || `Kerberos pre-authentication failed for '${targetUser || 'unknown'}'${ip ? ` from ${ip}` : ''}`, fields: { ...base.fields, status: getData(data, ['Status']), failure_code: getData(data, ['Status']), service_name: getData(data, ['ServiceName']), preauth_type: getData(data, ['PreAuthType']) } });
    case 4776:
      return mk({ action: 'windows_ntlm_validation_failed', event_type: 'authentication', outcome: 'failure', severity: 'medium', username: targetUser, message: renderedMessage || `NTLM credential validation failed for '${targetUser || 'unknown'}' from ${getData(data, ['Workstation']) || 'unknown workstation'}`, fields: { ...base.fields, workstation: getData(data, ['Workstation']), status: getData(data, ['Status']), error_code: getData(data, ['Status']), package_name: getData(data, ['PackageName']) } });
    case 1102:
      return mk({ action: 'windows_audit_log_cleared', event_type: 'audit', outcome: 'success', severity: 'critical', username: subjectUser, actor: subjectUser, message: renderedMessage || `The Windows Security audit log was cleared by '${subjectUser || 'unknown'}' on ${meta.computer || 'unknown host'}`, fields: { ...base.fields, logon_id: subjectLogonId, subject_domain: subjectDomain } });
    case 104:
      return mk({ action: 'windows_log_cleared', event_type: 'audit', outcome: 'success', severity: 'critical', username: subjectUser, actor: subjectUser, message: renderedMessage || `The Windows System event log was cleared on ${meta.computer || 'unknown host'}`, fields: { ...base.fields, logon_id: subjectLogonId } });
    case 4697:
      return mk({ action: 'windows_service_installed', event_type: 'service', outcome: 'success', severity: 'medium', username: subjectUser || getData(data, ['ServiceAccount']), actor: subjectUser || getData(data, ['ServiceAccount']), service_name: serviceName, command: getData(data, ['ServiceFileName']), message: renderedMessage || `A service '${serviceName || 'unknown'}' was installed on ${meta.computer || 'unknown host'} by '${subjectUser || 'unknown'}'`, fields: { ...base.fields, image_path: getData(data, ['ServiceFileName']), service_type: getData(data, ['ServiceType']), start_type: getData(data, ['ServiceStartType']), service_account: getData(data, ['ServiceAccount']) } });
    case 7045: {
      const acct = getData(data, ['AccountName']) || subjectUser;
      return mk({ action: 'windows_service_installed', event_type: 'service', outcome: 'success', severity: 'medium', username: acct, actor: acct, service_name: serviceName, command: getData(data, ['ImagePath']), message: renderedMessage || `A service '${serviceName || 'unknown'}' was installed on ${meta.computer || 'unknown host'} (${getData(data, ['ImagePath']) || 'no image path'})`, fields: { ...base.fields, image_path: getData(data, ['ImagePath']), service_type: getData(data, ['ServiceType']), start_type: getData(data, ['StartType']), account_name: acct } });
    }
    case 7036: {
      const svc = getData(data, ['param1', 'ServiceName']);
      const state = getData(data, ['param2']);
      return mk({ action: 'windows_service_state_changed', event_type: 'service', outcome: 'info', severity: 'info', service_name: svc, message: renderedMessage || `Service '${svc || 'unknown'}' on ${meta.computer || 'unknown host'} entered the ${state || 'unknown'} state`, fields: { ...base.fields, state, service_state: state } });
    }
    case 7040: {
      const svc = getData(data, ['ServiceName', 'param1']);
      return mk({ action: 'windows_service_start_type_changed', event_type: 'service', outcome: 'success', severity: 'medium', service_name: svc, message: renderedMessage || `Service '${svc || 'unknown'}' start type changed on ${meta.computer || 'unknown host'}`, fields: { ...base.fields, start_type_old: getData(data, ['StartTypeOld', 'param2']), start_type_new: getData(data, ['StartTypeNew', 'param3']) } });
    }
    case 4698:
      return mk({ action: 'windows_scheduled_task_created', event_type: 'process', outcome: 'success', severity: 'medium', username: subjectUser, actor: subjectUser, command: getData(data, ['TaskContent']), message: renderedMessage || `Scheduled task '${getData(data, ['TaskName']) || 'unknown'}' created by '${subjectUser || 'unknown'}'`, fields: { ...base.fields, task_name: getData(data, ['TaskName']) } });
    case 4699:
      return mk({ action: 'windows_scheduled_task_deleted', event_type: 'process', outcome: 'success', severity: 'low', username: subjectUser, actor: subjectUser, message: renderedMessage || `Scheduled task '${getData(data, ['TaskName']) || 'unknown'}' deleted by '${subjectUser || 'unknown'}'`, fields: { ...base.fields, task_name: getData(data, ['TaskName']) } });
    case 4702:
      return mk({ action: 'windows_scheduled_task_updated', event_type: 'process', outcome: 'success', severity: 'medium', username: subjectUser, actor: subjectUser, command: getData(data, ['TaskContent']), message: renderedMessage || `Scheduled task '${getData(data, ['TaskName']) || 'unknown'}' updated by '${subjectUser || 'unknown'}'`, fields: { ...base.fields, task_name: getData(data, ['TaskName']) } });
    case 4719:
      return mk({ action: 'windows_audit_policy_changed', event_type: 'audit', outcome: 'success', severity: 'medium', username: subjectUser, actor: subjectUser, message: renderedMessage || `System audit policy changed by '${subjectUser || 'unknown'}'`, fields: { ...base.fields, audit_policy_changes: getData(data, ['AuditPolicyChanges']), subcategory: getData(data, ['SubcategoryId']) } });
    case 5156:
    case 5157: {
      const allowed = eventIdNum === 5156;
      const src = normalizeIp(getData(data, ['SourceAddress']));
      const dst = normalizeIp(getData(data, ['DestAddress']));
      const spt = parsePort(getData(data, ['SourcePort']));
      const dpt = parsePort(getData(data, ['DestPort']));
      const app = getData(data, ['Application']);
      return mk({
        action: allowed ? 'windows_connection_allowed' : 'windows_connection_blocked',
        event_type: 'network', outcome: allowed ? 'success' : 'failure', severity: allowed ? 'info' : 'low',
        source_ip: src, destination_ip: dst, source_port: spt, destination_port: dpt, process_name: app,
        message: renderedMessage || `Windows Filtering Platform ${allowed ? 'allowed' : 'blocked'} ${getData(data, ['Protocol']) || ''} connection ${src || '?'}:${spt ?? '?'} → ${dst || '?'}:${dpt ?? '?'}${app ? ` (${app})` : ''}`,
        fields: { ...base.fields, direction: getData(data, ['Direction']), protocol: getData(data, ['Protocol']), application: app },
      });
    }
    default: {
      const action = `windows_event_${Number.isFinite(eventIdNum) ? eventIdNum : 'unknown'}`;
      const message = renderedMessage || `${meta.provider || 'Windows'} event ${eventId} on ${meta.computer || 'unknown host'}`;
      const type = inferEventType(action, message) || 'other';
      const level = Number.parseInt(String(meta.level ?? ''), 10);
      const severity = level === 1 ? 'critical' : level === 2 ? 'medium' : level === 3 ? 'low' : 'info';
      return mk({
        action, event_type: type, outcome: 'info', severity,
        username: targetUser || subjectUser || getData(data, ['UserName', 'AccountName', 'User']),
        source_ip: ip, source_port: ipPort, service_name: serviceName, process_name: processName, command,
        message,
      });
    }
  }
}

export function parseWindowsEventXml(xml, ctx = {}) {
  const systemMatch = /<System\b[^>]*>([\s\S]*?)<\/System>/.exec(xml);
  if (!systemMatch) throw new Error('Windows event XML is missing the <System> section.');
  const system = systemMatch[1];
  const eventId = getTag(system, 'EventID');
  const timeCreated = getAttrTag(system, 'TimeCreated', 'SystemTime');
  if (!eventId) throw new Error('Windows event XML is missing <EventID>.');
  if (!timeCreated) throw new Error('Windows event XML is missing <TimeCreated SystemTime="…">.');

  const data = {};
  const eventDataMatch = /<EventData\b[^>]*>([\s\S]*?)<\/EventData>/.exec(xml);
  if (eventDataMatch) Object.assign(data, parseEventDataBlock(eventDataMatch[1]));
  const userDataMatch = /<UserData\b[^>]*>([\s\S]*?)<\/UserData>/.exec(xml);
  if (userDataMatch) Object.assign(data, parseUserDataBlock(userDataMatch[1]));
  const messageMatch = /<Message(?:\s[^>]*)?>([\s\S]*?)<\/Message>/.exec(xml);
  const message = messageMatch ? decodeXmlEntities(messageMatch[1]).trim() : null;

  const providerAttrs = /<Provider\b([^>]*)\/?>/.exec(system);
  const executionAttrs = /<Execution\b([^>]*)\/?>/.exec(system);
  const provider = providerAttrs ? parseAttrs(providerAttrs[1]).Name || null : null;
  const execution = executionAttrs ? parseAttrs(executionAttrs[1]) : {};
  const meta = {
    eventId: eventId.trim(),
    timestampValue: timeCreated,
    timestampRaw: timeCreated,
    channel: getTag(system, 'Channel') || 'Windows Event Log',
    provider,
    computer: getTag(system, 'Computer'),
    recordId: getTag(system, 'EventRecordID'),
    level: getTag(system, 'Level'),
    task: getTag(system, 'Task'),
    keywords: getTag(system, 'Keywords'),
    executionPid: execution.ProcessID || null,
    message,
  };
  const partial = buildWindowsEvent(meta, data);
  return finalizeEvent(partial, ctx);
}

function normalizeJsonDataObject(input, eventId) {
  const data = {};
  if (input === null || input === undefined) return data;
  const propNames = PROP_NAMES[eventId] || [];
  const addValue = (name, value) => {
    if (!name) return;
    if (isPlainObject(value) && Object.prototype.hasOwnProperty.call(value, 'Value')) value = value.Value;
    if (value === null || value === undefined) { data[name] = ''; return; }
    if (typeof value === 'object') { try { data[name] = JSON.stringify(value); } catch { data[name] = String(value); } }
    else data[name] = value;
  };
  if (Array.isArray(input)) {
    input.forEach((item, idx) => {
      if (isPlainObject(item)) {
        if (item.Name || item.name) addValue(item.Name || item.name, item.Value ?? item.value ?? '');
        else if (item.Key || item.key) addValue(item.Key || item.key, item.Value ?? item.value ?? '');
        else addValue(propNames[idx] || `Data_${idx}`, item.Value ?? item.value ?? item);
      } else {
        addValue(propNames[idx] || `Data_${idx}`, item);
      }
    });
  } else if (isPlainObject(input)) {
    for (const [k, v] of Object.entries(input)) addValue(k, v);
  }
  return data;
}

export function looksLikeWindowsRecord(obj) {
  if (!isPlainObject(obj)) return false;
  const hasId = obj.EventID !== undefined || obj.EventId !== undefined || obj.EventCode !== undefined
    || (obj.Id !== undefined && (obj.ProviderName || obj.LogName || obj.Channel || obj.TimeCreated || obj.Properties || obj.Computer));
  if (!hasId) return false;
  return Boolean(obj.ProviderName || obj.Provider || obj.LogName || obj.Channel || obj.Computer || obj.MachineName || obj.TimeCreated || obj.Properties || obj.EventData || obj.RecordId || obj.EventRecordID);
}

export function parseWindowsRecord(obj, ctx = {}) {
  if (!looksLikeWindowsRecord(obj)) {
    return normalizeGenericRecord(obj, { ...ctx, sourceType: 'windows_event' });
  }
  const eventIdRaw = obj.EventID ?? obj.EventId ?? obj.EventCode ?? obj.Id ?? obj.event_id;
  if (eventIdRaw === undefined || eventIdRaw === null || eventIdRaw === '') throw new Error('Windows JSON record is missing EventID/Id.');
  const eventId = String(eventIdRaw).trim();
  const tsValue = pickRaw(obj, ['TimeCreated', 'TimeGenerated', 'Timestamp', '@timestamp', 'EventTime', 'DateCreated', 'timestamp']);
  if (tsValue === undefined) throw new Error('Windows JSON record is missing TimeCreated/Timestamp.');
  const tsRaw = typeof tsValue === 'object' ? JSON.stringify(tsValue) : String(tsValue);
  const provider = pickScalar(obj, ['ProviderName', 'Provider.Name', 'Provider', 'provider', 'SourceName']);
  const channel = pickScalar(obj, ['LogName', 'Channel', 'ChannelName', 'log_name']) || 'Windows Event Log';
  const computer = pickScalar(obj, ['Computer', 'MachineName', 'ComputerName', 'Hostname', 'hostname', 'host']);
  const level = pickScalar(obj, ['Level', 'LevelDisplayName', 'Severity']);
  const recordId = pickScalar(obj, ['RecordId', 'EventRecordID', 'RecordID', 'record_id']);
  const renderedMessage = pickScalar(obj, ['Message', 'message', 'RenderingInfo.Message', 'Description']);
  const data = {};
  if (obj.EventData !== undefined) Object.assign(data, normalizeJsonDataObject(obj.EventData, eventId));
  if (obj.UserData !== undefined) Object.assign(data, normalizeJsonDataObject(obj.UserData, eventId));
  if (obj.Properties !== undefined) Object.assign(data, normalizeJsonDataObject(obj.Properties, eventId));
  for (const [k, v] of Object.entries(obj)) {
    if (v === null || typeof v === 'object') continue;
    if (ALL_DATA_NAMES.has(k.toLowerCase()) && data[k] === undefined) data[k] = v;
  }
  const meta = {
    eventId,
    timestampValue: tsValue,
    timestampRaw: tsRaw,
    channel,
    provider: provider || null,
    computer: computer || null,
    recordId: recordId || null,
    level: level !== undefined ? String(level) : null,
    task: pickScalar(obj, ['Task', 'TaskDisplayName']) || null,
    keywords: pickScalar(obj, ['Keywords']) || null,
    message: renderedMessage || null,
  };
  const partial = buildWindowsEvent(meta, data);
  return finalizeEvent(partial, ctx);
}

export async function* parseWindowsXmlFile(filePath, ctx = {}) {
  const nowMs = ctx.nowMs ?? Date.now();
  // XML exports can contain multiple lines per event; read whole text (bounded by upload size limit).
  const fs = await import('node:fs');
  const text = (await fs.promises.readFile(filePath, 'utf8')).replace(/^\uFEFF/, '');
  let any = false;
  try {
    for (const item of splitXmlEvents(text)) {
      any = true;
      if (item.malformed) {
        yield { malformed: true, raw: item.raw, error: item.error, lineNumber: item.lineNumber };
        continue;
      }
      try {
        const event = parseWindowsEventXml(item.xml, { nowMs });
        yield { event, raw: item.xml, lineNumber: item.lineNumber };
      } catch (err) {
        yield { malformed: true, raw: item.xml, error: err.message, lineNumber: item.lineNumber };
      }
    }
  } catch (err) {
    if (!any) yield { malformed: true, raw: text.slice(0, 4096), error: err.message, lineNumber: 1 };
  }
}

export async function* parseWindowsJsonStream(filePath, ctx = {}) {
  // Delegate to the JSON record stream, forcing Windows parsing for each object.
  const { streamJsonRecords } = await import('./json.js');
  for await (const rec of streamJsonRecords(filePath, { ...ctx, forceWindows: true })) {
    if (rec.malformed) { yield rec; continue; }
    try {
      const event = parseWindowsRecord(rec.value, { nowMs: ctx.nowMs });
      yield { event, raw: rec.raw, lineNumber: rec.lineNumber };
    } catch (err) {
      yield { malformed: true, raw: rec.raw, error: err.message, lineNumber: rec.lineNumber };
    }
  }
}

export async function* parseWindowsEvtx(filePath, ctx = {}) {
  const nowMs = ctx.nowMs ?? Date.now();
  let EvtxFile;
  try {
    ({ EvtxFile } = await import('@ts-evtx/core'));
  } catch (err) {
    yield { malformed: true, raw: '', error: `EVTX support requires the @ts-evtx/core package (npm install): ${err.message}`, lineNumber: 1 };
    return;
  }
  let recordIndex = 0;
  try {
    for await (const record of EvtxFile.streamRecords(filePath)) {
      recordIndex++;
      let xml = null;
      try {
        xml = record.renderXml();
        const event = parseWindowsEventXml(xml, { nowMs });
        yield { event, raw: xml, lineNumber: recordIndex };
      } catch (err) {
        yield { malformed: true, raw: xml ? xml.slice(0, 8192) : `EVTX record #${recordIndex} (could not be rendered)`, error: `EVTX record #${recordIndex}: ${err.message}`, lineNumber: recordIndex };
      }
    }
  } catch (err) {
    if (recordIndex === 0) {
      yield { malformed: true, raw: '', error: `Unable to parse EVTX file: ${err.message}`, lineNumber: 1 };
    } else {
      yield { malformed: true, raw: `EVTX stream stopped after record #${recordIndex}`, error: `EVTX stream error after record #${recordIndex}: ${err.message}`, lineNumber: recordIndex + 1 };
    }
  }
}

export { LOGON_TYPES };
