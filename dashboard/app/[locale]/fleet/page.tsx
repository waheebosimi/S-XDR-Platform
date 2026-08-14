import { FleetControlCenter } from "@/components/fleet/FleetControlCenter";

export default function FleetPage({
  params,
}: {
  params: { locale: string };
}) {
  return <FleetControlCenter locale={params?.locale || "ar"} />;
}
