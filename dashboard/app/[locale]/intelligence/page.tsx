import IntelligenceCommandCenter from "@/components/intelligence/IntelligenceCommandCenter";

export default function Page({ params }: { params: { locale: string } }) {
  return <IntelligenceCommandCenter locale={params.locale} />;
}
