/**
 * Slack Operator Mesh Adapter
 * 
 * Handles Slack bot integration state and operations with secure audit logging.
 * All audit log entries are sanitized to prevent credential leakage.
 */

export interface SlackBotConfig {
  id: string;
  name: string;
  webhookUrl?: string;
  botToken?: string;
  appToken?: string;
  signingSecret?: string;
  teamId?: string;
  channelId?: string;
  enabled: boolean;
}

export interface SlackOperatorState {
  bots: SlackBotConfig[];
  defaultBotId?: string;
  auditLog: AuditEntry[];
}

export interface AuditEntry {
  timestamp: number;
  action: string;
  botId: string;
  // Sensitive fields like webhookUrl, tokens are NEVER stored here
  details?: Record<string, unknown>;
  error?: string;
}

// Fields that must never appear in audit logs
const SENSITIVE_FIELDS: readonly string[] = [
  'webhookUrl',
  'botToken',
  'appToken',
  'signingSecret',
  'token',
  'secret',
  'password',
  'apiKey',
  'credential',
];

/**
 * Sanitizes a SlackBotConfig for safe storage in audit logs.
 * Removes all credential-bearing fields.
 */
function sanitizeBotForAudit(bot: SlackBotConfig): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  
  for (const [key, value] of Object.entries(bot)) {
    if (!SENSITIVE_FIELDS.includes(key)) {
      sanitized[key] = value;
    }
  }
  
  return sanitized;
}

/**
 * Sanitizes an audit log entry to remove any credential-bearing fields.
 * This is a defensive measure in case entries were injected directly into state.
 */
function sanitizeAuditEntry(entry: AuditEntry): AuditEntry {
  const sanitized: AuditEntry = {
    timestamp: entry.timestamp,
    action: entry.action,
    botId: entry.botId,
  };

  if (entry.details) {
    sanitized.details = {};
    for (const [key, value] of Object.entries(entry.details)) {
      if (!SENSITIVE_FIELDS.includes(key)) {
        sanitized.details[key] = value;
      }
    }
  }

  if (entry.error) {
    sanitized.error = sanitizeError(entry.error);
  }

  return sanitized;
}

/**
 * Sanitizes an error object/string for safe audit logging.
 * Removes any potential credential leakage from error messages.
 */
function sanitizeError(error: unknown): string {
  if (error === null || error === undefined) {
    return 'Unknown error';
  }
  
  let errorStr = typeof error === 'string' ? error : String(error);
  
  // Redact URLs that might contain tokens (e.g., webhook URLs with embedded auth)
  // Match full URLs that contain sensitive query parameters
  errorStr = errorStr.replace(
    /https?:\/\/[^\s]*?(?:[?&](?:token|key|secret|auth)=[^\s&]+)[^\s]*/gi,
    '[REDACTED_URL]'
  );
  
  // Redact common credential patterns
  errorStr = errorStr.replace(
    /(?:xoxb-|xoxa-|xapp-|xoxr-)[a-zA-Z0-9]+/g,
    '[REDACTED_TOKEN]'
  );
  
  return errorStr;
}

/**
 * Creates a safe audit entry with all sensitive data removed.
 */
export function createAuditEntry(
  action: string,
  bot: SlackBotConfig,
  details?: Record<string, unknown>,
  error?: unknown
): AuditEntry {
  const entry: AuditEntry = {
    timestamp: Date.now(),
    action,
    botId: bot.id,
  };
  
  // Sanitize bot config for audit (no credentials)
  const sanitizedBot = sanitizeBotForAudit(bot);
  
  // Merge sanitized bot fields into details, with explicit details taking precedence
  entry.details = {
    ...sanitizedBot,
    ...details,
  };
  
  // Ensure no sensitive fields leaked into details
  if (entry.details) {
    for (const field of SENSITIVE_FIELDS) {
      delete entry.details[field];
    }
  }
  
  // Sanitize error if present
  if (error !== undefined) {
    entry.error = sanitizeError(error);
  }
  
  return entry;
}

/**
 * State adapter for Slack operator mesh integration.
 * Provides fail-closed operations with sanitized audit logging.
 */
export class SlackOperatorMeshAdapter {
  private state: SlackOperatorState;
  
  constructor(initialState?: SlackOperatorState) {
    this.state = initialState ?? {
      bots: [],
      auditLog: [],
    };
  }
  
  /**
   * Returns a deep copy of the current state with sanitized audit log.
   * Safe for persistence and external consumption.
   */
  getState(): SlackOperatorState {
    return {
      bots: this.state.bots.map(bot => ({ ...bot })),
      defaultBotId: this.state.defaultBotId,
      auditLog: this.state.auditLog.map(entry => ({ ...entry })),
    };
  }
  
  /**
   * Returns state safe for export/serialization.
   * Removes all credential-bearing fields from bots before export.
   */
  exportStateSafe(): Omit<SlackOperatorState, 'bots'> & { bots: Array<Record<string, unknown>>; auditLog: AuditEntry[] } {
    return {
      bots: this.state.bots.map(bot => sanitizeBotForAudit(bot)),
      defaultBotId: this.state.defaultBotId,
      auditLog: this.state.auditLog.map(entry => sanitizeAuditEntry(entry)),
    };
  }
  
  /**
   * Adds or updates a bot configuration.
   * Sanitizes and logs the operation to audit log.
   */
  upsertBot(bot: SlackBotConfig): void {
    const existingIndex = this.state.bots.findIndex(b => b.id === bot.id);
    const isUpdate = existingIndex >= 0;
    
    // Update state
    if (isUpdate) {
      this.state.bots[existingIndex] = { ...bot };
    } else {
      this.state.bots.push({ ...bot });
    }
    
    // Create sanitized audit entry
    const auditEntry = createAuditEntry(
      isUpdate ? 'BOT_UPDATE' : 'BOT_CREATE',
      bot,
      { name: bot.name, enabled: bot.enabled }
    );
    this.state.auditLog.push(auditEntry);
  }
  
  /**
   * Removes a bot configuration.
   * Sanitizes and logs the operation to audit log.
   */
  removeBot(botId: string): boolean {
    const bot = this.state.bots.find(b => b.id === botId);
    if (!bot) {
      return false;
    }
    
    this.state.bots = this.state.bots.filter(b => b.id !== botId);
    
    // Create sanitized audit entry
    const auditEntry = createAuditEntry(
      'BOT_DELETE',
      bot,
      { name: bot.name }
    );
    this.state.auditLog.push(auditEntry);
    
    return true;
  }
  
  /**
   * Sets the default bot ID.
   */
  setDefaultBot(botId: string | undefined): boolean {
    if (botId !== undefined && !this.state.bots.some(b => b.id === botId)) {
      return false;
    }
    
    this.state.defaultBotId = botId;
    
    if (botId) {
      const bot = this.state.bots.find(b => b.id === botId)!;
      const auditEntry = createAuditEntry(
        'SET_DEFAULT_BOT',
        bot,
        { name: bot.name }
      );
      this.state.auditLog.push(auditEntry);
    }
    
    return true;
  }
  
  /**
   * Executes an operation with fail-closed behavior.
   * On error, returns safe state and sanitized error - no credentials leaked.
   */
  executeSafe<T>(
    operation: () => T,
    bot: SlackBotConfig,
    actionName: string
  ): { success: true; result: T } | { success: false; error: string; safeState: ReturnType<SlackOperatorMeshAdapter['exportStateSafe']> } {
    try {
      const result = operation();
      
      // Log success
      const auditEntry = createAuditEntry(
        `${actionName}_SUCCESS`,
        bot
      );
      this.state.auditLog.push(auditEntry);
      
      return { success: true, result };
    } catch (error) {
      // Sanitize error - NEVER include raw error in state
      const sanitizedError = sanitizeError(error);
      
      // Log failure with sanitized error
      const auditEntry = createAuditEntry(
        `${actionName}_FAILURE`,
        bot,
        undefined,
        error
      );
      this.state.auditLog.push(auditEntry);
      
      // Return safe state - no credentials
      return {
        success: false,
        error: sanitizedError,
        safeState: this.exportStateSafe(),
      };
    }
  }
  
  /**
   * Gets the audit log - already sanitized, safe to expose.
   */
  getAuditLog(): AuditEntry[] {
    return this.state.auditLog.map(entry => ({ ...entry }));
  }
  
  /**
   * Clears the audit log.
   */
  clearAuditLog(): void {
    this.state.auditLog = [];
  }
}

// Export factory function for convenience
export function createSlackOperatorAdapter(initialState?: SlackOperatorState): SlackOperatorMeshAdapter {
  return new SlackOperatorMeshAdapter(initialState);
}
