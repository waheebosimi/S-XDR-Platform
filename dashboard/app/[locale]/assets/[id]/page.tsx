import { AssetWorkbenchPro } from "@/components/endpoints/AssetWorkbenchPro";

export default function AssetAliasPage({ params }: { params: { locale: string; id: string } }) {
  const locale = params?.locale || "ar";
  const asset = decodeURIComponent(params?.id || "");
  return <AssetWorkbenchPro locale={locale} asset={asset} />;
}
