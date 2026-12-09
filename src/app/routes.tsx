import type { ComponentType } from 'react';
import {
  BookOpen,
  Briefcase,
  Crosshair,
  FileText,
  Fingerprint,
  LayoutDashboard,
  MessageSquareText,
  Settings,
  Telescope,
  Workflow,
  type LucideIcon,
} from 'lucide-react';
import { OverviewScreen } from '../features/overview/OverviewScreen';
import { CopilotScreen } from '../features/copilot/CopilotScreen';
import { LookupScreen } from '../features/lookup/LookupScreen';
import { TargetsScreen } from '../features/targets/TargetsScreen';
import { IndicatorsScreen } from '../features/indicators/IndicatorsScreen';
import { CasesScreen } from '../features/cases/CasesScreen';
import { PlaybooksScreen } from '../features/playbooks/PlaybooksScreen';
import { ReportsScreen } from '../features/reports/ReportsScreen';
import { KnowledgeScreen } from '../features/knowledge/KnowledgeScreen';
import { SettingsScreen } from '../features/settings/SettingsScreen';

/**
 * The single registry of screens. The sidebar, the command palette, the
 * router and keyboard shortcuts all read from here, so adding a screen
 * means adding one entry.
 */
export interface RouteDef {
  id: string;
  label: string;
  icon: LucideIcon;
  group: 'Investigate' | 'Track' | 'Respond' | 'System';
  component: ComponentType;
  /** Extra words the command palette should match. */
  keywords?: string;
  /** g + key shortcut */
  shortcut?: string;
  /** Full-bleed screens manage their own scrolling (e.g. chat). */
  fullBleed?: boolean;
}

export const ROUTES: RouteDef[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, group: 'Investigate', component: OverviewScreen, keywords: 'home dashboard', shortcut: 'o' },
  { id: 'copilot', label: 'Copilot', icon: MessageSquareText, group: 'Investigate', component: CopilotScreen, keywords: 'chat ai ask gemini', shortcut: 'c', fullBleed: true },
  { id: 'lookup', label: 'Lookup', icon: Telescope, group: 'Investigate', component: LookupScreen, keywords: 'threat intel reputation search enrich', shortcut: 'l' },
  { id: 'targets', label: 'Targets', icon: Crosshair, group: 'Track', component: TargetsScreen, keywords: 'assets inventory scope ip domain', shortcut: 't' },
  { id: 'indicators', label: 'Indicators', icon: Fingerprint, group: 'Track', component: IndicatorsScreen, keywords: 'ioc ledger blocklist stix', shortcut: 'i' },
  { id: 'cases', label: 'Cases', icon: Briefcase, group: 'Track', component: CasesScreen, keywords: 'incidents investigations timeline', shortcut: 'k' },
  { id: 'playbooks', label: 'Playbooks', icon: Workflow, group: 'Respond', component: PlaybooksScreen, keywords: 'workflow automation soar runbook', shortcut: 'p' },
  { id: 'reports', label: 'Reports', icon: FileText, group: 'Respond', component: ReportsScreen, keywords: 'export pdf print summary', shortcut: 'r' },
  { id: 'knowledge', label: 'Knowledge', icon: BookOpen, group: 'Respond', component: KnowledgeScreen, keywords: 'documents rag policy sop upload', shortcut: 'n' },
  { id: 'settings', label: 'Settings', icon: Settings, group: 'System', component: SettingsScreen, keywords: 'theme connectors api keys', shortcut: ',' },
];

export const routeById = (id: string) => ROUTES.find((r) => r.id === id) ?? ROUTES[0];
