import { BookOpen, Cpu, FileText, Globe, Link2, Monitor, User, type LucideIcon } from "lucide-react";

export const ENTITY_ICON: Record<string, LucideIcon> = {
  user: User,
  host: Monitor,
  process: Cpu,
  ip: Globe,
  domain: Link2,
  rule: BookOpen,
};

export function EntityIcon({ type, size = 14 }: { type: string; size?: number }) {
  const Icon = ENTITY_ICON[type] ?? FileText;
  return <Icon size={size} aria-hidden />;
}
