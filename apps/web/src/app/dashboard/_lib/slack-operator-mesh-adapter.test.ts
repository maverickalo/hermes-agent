/**
 * Tests for Slack Operator Mesh Adapter
 * 
 * Focus: Verify audit log sanitization prevents credential leakage
 * in fail-closed error paths and normal operations.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  SlackOperatorMeshAdapter,
  createSlackOperatorAdapter,
  createAuditEntry,
  type SlackBotConfig,
  type SlackOperatorState,
} from './slack-operator-mesh-adapter';

describe('SlackOperatorMeshAdapter', () => {
  let adapter: SlackOperatorMeshAdapter;
  
  const mockBot: SlackBotConfig = {
    id: 'bot-123',
    name: 'Test Bot',
    webhookUrl: 'https://example.com/fake-webhook-url-for-testing-only',
    botToken: 'xoxb-FAKE-TOKEN-FOR-TESTS-123',
    appToken: 'xapp-FAKE-APP-TOKEN-FOR-TESTS-456',
    signingSecret: 'fake-signing-secret-for-tests',
    teamId: 'T00000000',
    channelId: 'C00000000',
    enabled: true,
  };
  
  beforeEach(() => {
    adapter = createSlackOperatorAdapter();
  });
  
  describe('createAuditEntry', () => {
    it('should create audit entry without sensitive fields', () => {
      const entry = createAuditEntry('TEST_ACTION', mockBot, { extra: 'data' });
      
      expect(entry.action).toBe('TEST_ACTION');
      expect(entry.botId).toBe('bot-123');
      expect(entry.timestamp).toBeGreaterThan(0);
      
      // Verify sensitive fields are NOT present
      expect(entry.details).not.toHaveProperty('webhookUrl');
      expect(entry.details).not.toHaveProperty('botToken');
      expect(entry.details).not.toHaveProperty('appToken');
      expect(entry.details).not.toHaveProperty('signingSecret');
      
      // Verify safe fields ARE present
      expect(entry.details).toHaveProperty('id', 'bot-123');
      expect(entry.details).toHaveProperty('name', 'Test Bot');
      expect(entry.details).toHaveProperty('enabled', true);
      expect(entry.details).toHaveProperty('teamId', 'T00000000');
      expect(entry.details).toHaveProperty('channelId', 'C00000000');
      expect(entry.details).toHaveProperty('extra', 'data');
    });
    
    it('should sanitize errors containing credentials', () => {
      const errorWithToken = new Error('Failed with token xoxb-secret-token-abc123');
      const entry = createAuditEntry('TEST_FAILURE', mockBot, undefined, errorWithToken);
      
      expect(entry.error).toBeDefined();
      expect(entry.error).not.toContain('xoxb-secret-token-abc123');
      expect(entry.error).toContain('[REDACTED_TOKEN]');
    });
    
    it('should sanitize errors containing URLs with embedded auth', () => {
      const errorWithUrl = new Error('Request failed: https://hooks.slack.com/services?token=secret123&auth=key456');
      const entry = createAuditEntry('TEST_FAILURE', mockBot, undefined, errorWithUrl);
      
      expect(entry.error).toBeDefined();
      expect(entry.error).not.toContain('token=secret123');
      expect(entry.error).not.toContain('auth=key456');
      expect(entry.error).toContain('[REDACTED_URL]');
    });
    
    it('should strip sensitive fields from details even if explicitly provided', () => {
      const entry = createAuditEntry('TEST_ACTION', mockBot, {
        webhookUrl: 'should-be-stripped',
        botToken: 'should-be-stripped',
        safeField: 'should-remain',
      });
      
      expect(entry.details).not.toHaveProperty('webhookUrl');
      expect(entry.details).not.toHaveProperty('botToken');
      expect(entry.details).toHaveProperty('safeField', 'should-remain');
    });
  });
  
  describe('exportStateSafe', () => {
    it('should export state without credential-bearing fields', () => {
      adapter.upsertBot(mockBot);
      
      const exported = adapter.exportStateSafe();
      
      expect(exported.bots).toHaveLength(1);
      
      const exportedBot = exported.bots[0];
      
      // Sensitive fields must be absent
      expect(exportedBot).not.toHaveProperty('webhookUrl');
      expect(exportedBot).not.toHaveProperty('botToken');
      expect(exportedBot).not.toHaveProperty('appToken');
      expect(exportedBot).not.toHaveProperty('signingSecret');
      
      // Safe fields must be present
      expect(exportedBot).toHaveProperty('id', 'bot-123');
      expect(exportedBot).toHaveProperty('name', 'Test Bot');
      expect(exportedBot).toHaveProperty('enabled', true);
      expect(exportedBot).toHaveProperty('teamId', 'T00000000');
      expect(exportedBot).toHaveProperty('channelId', 'C00000000');
    });
    
    it('should preserve audit log in export', () => {
      adapter.upsertBot(mockBot);

      const exported = adapter.exportStateSafe();

      expect(exported.auditLog).toHaveLength(1);
      expect(exported.auditLog[0].action).toBe('BOT_CREATE');
      expect(exported.auditLog[0].details).not.toHaveProperty('botToken');
    });

    // REGRESSION TEST: This test injects credential-bearing auditLog entries directly
    // and verifies they are sanitized in exportStateSafe before being returned
    it('REGRESSION: should sanitize injected credential-bearing auditLog entries in exportStateSafe', () => {
      // Create state with injected credential-bearing auditLog entry
      const maliciousState: SlackOperatorState = {
        bots: [mockBot],
        auditLog: [
          {
            timestamp: Date.now(),
            action: 'MALICIOUS_INJECTION',
            botId: 'bot-123',
            // These credential-bearing fields should be sanitized
            details: {
              webhookUrl: 'https://hooks.slack.example.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX',
              botToken: 'xoxb-1...UvWx',
              appToken: 'xapp-1-1234567890-1234567890-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890AbCdEfGhIjKl',
              signingSecret: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6',
              safeField: 'this-should-remain',
            },
          },
        ],
      };

      // Create adapter with malicious state
      const maliciousAdapter = createSlackOperatorAdapter(maliciousState);

      // Export state safely
      const exported = maliciousAdapter.exportStateSafe();

      // Verify auditLog entries are sanitized - no raw credentials should appear
      const auditEntry = exported.auditLog[0];

      // Verify sensitive fields are stripped from audit log details
      expect(auditEntry.details).not.toHaveProperty('webhookUrl');
      expect(auditEntry.details).not.toHaveProperty('botToken');
      expect(auditEntry.details).not.toHaveProperty('appToken');
      expect(auditEntry.details).not.toHaveProperty('signingSecret');

      // Verify safe fields are preserved
      expect(auditEntry.details).toHaveProperty('safeField', 'this-should-remain');

      // Verify no raw Slack URL/token/destination appears in stringified auditLog
      const exportedJson = JSON.stringify(exported.auditLog);
      expect(exportedJson).not.toContain('hooks.slack');
      expect(exportedJson).not.toContain('xoxb-');
      expect(exportedJson).not.toContain('xapp-');
      expect(exportedJson).not.toContain('a1b2c3d4e5f6');
    });
  });
  
  describe('executeSafe (fail-closed path)', () => {
    it('should return sanitized state on error without leaking credentials', () => {
      adapter.upsertBot(mockBot);
      
      const result = adapter.executeSafe(
        () => {
          throw new Error('Connection failed: token=xoxb-leaked-secret');
        },
        mockBot,
        'SEND_MESSAGE'
      );
      
      expect(result.success).toBe(false);
      
      if (!result.success) {
        // Error should be sanitized
        expect(result.error).not.toContain('xoxb-leaked-secret');
        expect(result.error).toContain('[REDACTED_TOKEN]');
        
        // Safe state should not contain credentials
        expect(result.safeState.bots[0]).not.toHaveProperty('botToken');
        expect(result.safeState.bots[0]).not.toHaveProperty('webhookUrl');
        expect(result.safeState.bots[0]).toHaveProperty('id', 'bot-123');
      }
    });
    
    it('should log sanitized error to audit log on failure', () => {
      adapter.executeSafe(
        () => {
          throw new Error('Webhook error: https://hooks.slack.com?auth=secret');
        },
        mockBot,
        'TEST_OP'
      );
      
      const auditLog = adapter.getAuditLog();
      const failureEntry = auditLog.find(e => e.action === 'TEST_OP_FAILURE');
      
      expect(failureEntry).toBeDefined();
      expect(failureEntry!.error).not.toContain('auth=secret');
      expect(failureEntry!.error).toContain('[REDACTED_URL]');
    });
    
    it('should return result on success', () => {
      const result = adapter.executeSafe(
        () => ({ messageId: 'msg-123' }),
        mockBot,
        'SEND_MESSAGE'
      );
      
      expect(result.success).toBe(true);
      
      if (result.success) {
        expect(result.result).toEqual({ messageId: 'msg-123' });
      }
      
      // Success should be logged
      const auditLog = adapter.getAuditLog();
      expect(auditLog.some(e => e.action === 'SEND_MESSAGE_SUCCESS')).toBe(true);
    });
  });
  
  describe('upsertBot', () => {
    it('should add bot and create sanitized audit entry', () => {
      adapter.upsertBot(mockBot);
      
      const state = adapter.getState();
      expect(state.bots).toHaveLength(1);
      expect(state.bots[0].botToken).toBeDefined();
      expect(state.bots[0].botToken).toContain('xoxb');
      
      // Audit log should not have sensitive data
      expect(state.auditLog).toHaveLength(1);
      expect(state.auditLog[0].details).not.toHaveProperty('botToken');
      expect(state.auditLog[0].details).not.toHaveProperty('webhookUrl');
    });
    
    it('should update existing bot and log sanitized update', () => {
      adapter.upsertBot(mockBot);
      
      const updatedBot = { ...mockBot, name: 'Updated Bot' };
      adapter.upsertBot(updatedBot);
      
      const state = adapter.getState();
      expect(state.bots[0].name).toBe('Updated Bot');
      
      // Should have create and update audit entries
      expect(state.auditLog).toHaveLength(2);
      expect(state.auditLog[1].action).toBe('BOT_UPDATE');
      expect(state.auditLog[1].details).not.toHaveProperty('botToken');
    });
  });
  
  describe('removeBot', () => {
    it('should remove bot and create sanitized audit entry', () => {
      adapter.upsertBot(mockBot);
      const removed = adapter.removeBot('bot-123');
      
      expect(removed).toBe(true);
      
      const state = adapter.getState();
      expect(state.bots).toHaveLength(0);
      
      // Audit log should have sanitized delete entry
      expect(state.auditLog).toHaveLength(2);
      expect(state.auditLog[1].action).toBe('BOT_DELETE');
      expect(state.auditLog[1].details).toHaveProperty('name', 'Test Bot');
      expect(state.auditLog[1].details).not.toHaveProperty('webhookUrl');
    });
    
    it('should return false for non-existent bot', () => {
      const removed = adapter.removeBot('non-existent');
      expect(removed).toBe(false);
    });
  });
  
  describe('getState vs exportStateSafe', () => {
    it('getState should include credentials for internal use', () => {
      adapter.upsertBot(mockBot);
      
      const state = adapter.getState();
      
      // Internal state keeps credentials
      expect(state.bots[0]).toHaveProperty('botToken');
      expect(state.bots[0]).toHaveProperty('webhookUrl');
      
      // But audit log is still sanitized
      expect(state.auditLog[0].details).not.toHaveProperty('botToken');
    });
    
    it('exportStateSafe should never include credentials', () => {
      adapter.upsertBot(mockBot);
      
      const exported = adapter.exportStateSafe();
      
      // Exported state must never have credentials
      expect(exported.bots[0]).not.toHaveProperty('botToken');
      expect(exported.bots[0]).not.toHaveProperty('webhookUrl');
      expect(exported.bots[0]).not.toHaveProperty('appToken');
      expect(exported.bots[0]).not.toHaveProperty('signingSecret');
    });
  });
});
