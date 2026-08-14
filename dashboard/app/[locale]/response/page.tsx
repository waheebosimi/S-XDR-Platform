import { DecisionCenterLive } from "@/components/response/DecisionCenterLive";

export default function ResponsePage({ params }: { params: { locale: string } }) {
  return <DecisionCenterLive locale={params.locale} />;
}
