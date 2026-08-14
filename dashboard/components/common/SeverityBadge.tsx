import { Badge } from "./Badge";

export function SeverityBadge({ severity }: { severity: number | string | undefined }) {
  const value = Number(severity || 0);
  if (value >= 8) return <Badge tone="danger">Critical {value}</Badge>;
  if (value >= 6) return <Badge tone="warn">High {value}</Badge>;
  if (value >= 3) return <Badge tone="info">Medium {value}</Badge>;
  return <Badge tone="success">Low {value}</Badge>;
}
