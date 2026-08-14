import { AssetWorkbenchPro } from "@/components/endpoints/AssetWorkbenchPro";

export async function generateMetadata({ params }: { params: { locale: string; agent: string } }) {
  const agent = decodeURIComponent(params?.agent || "");
  return {
    title: agent ? `S-XDR | ${agent}` : "S-XDR | Endpoint",
  };
}

export default function EndpointAgentPage({ params }: { params: { locale: string; agent: string } }) {
  const locale = params?.locale || "ar";
  const agent = decodeURIComponent(params?.agent || "");
  return <AssetWorkbenchPro locale={locale} asset={agent} />;
}
