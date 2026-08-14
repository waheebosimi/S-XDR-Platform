import CaseIntelligenceWorkbench from "@/components/soc/CaseIntelligenceWorkbench";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default function Page({ params }: { params: { locale: string; id: string } }) {
  return <CaseIntelligenceWorkbench locale={params.locale === "en" ? "en" : "ar"} id={params.id} />;
}
