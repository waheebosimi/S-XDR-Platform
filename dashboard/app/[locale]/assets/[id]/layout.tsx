import AssetConsistencyPanel from "@/components/assets/AssetConsistencyPanel";
export default function AssetDetailLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <AssetConsistencyPanel />
      {children}
    </>
  );
}
