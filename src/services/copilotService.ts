import { api, ApiError } from './api';
import { localAnswer } from './localEngine';
import type { CopilotMessage, KnowledgeDoc } from '../types';

export const MODELS = [
  { id: 'gemini-2.5-flash', label: 'Gemini 2.5 Flash', hint: 'Fast answers' },
  { id: 'gemini-2.5-pro', label: 'Gemini 2.5 Pro', hint: 'Deeper reasoning, slower' },
  { id: 'local', label: 'Local engine', hint: 'Offline playbooks, no key needed' },
] as const;

export type ModelId = (typeof MODELS)[number]['id'];

export interface CopilotReply {
  content: string;
  engine: 'gemini' | 'local';
  model: string;
  note?: string;
}

export async function askCopilot(
  history: CopilotMessage[],
  opts: { model: ModelId; aiAvailable: boolean; target?: string; docs: KnowledgeDoc[] },
): Promise<CopilotReply> {
  const last = history[history.length - 1]?.content ?? '';
  const local = (note?: string): CopilotReply => ({
    content: localAnswer(last, { target: opts.target, docs: opts.docs }),
    engine: 'local',
    model: 'Local engine',
    note,
  });

  if (opts.model === 'local' || !opts.aiAvailable) return local();

  try {
    const r = await api<{ content: string; model: string }>('/copilot/chat', {
      method: 'POST',
      body: {
        model: opts.model,
        messages: history
          .filter((m) => m.content.trim())
          .slice(-20)
          .map((m) => ({ role: m.role, content: m.content })),
        context: opts.target ? { target: opts.target } : undefined,
      },
    });
    return { content: r.content, engine: 'gemini', model: r.model };
  } catch (e) {
    const msg = e instanceof ApiError ? e.message : 'The AI model could not be reached.';
    return local(`${msg} Answered with the local engine instead.`);
  }
}
