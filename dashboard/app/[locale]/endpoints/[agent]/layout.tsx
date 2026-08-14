import AssetConsistencyPanel from "@/components/assets/AssetConsistencyPanel";

export default function EndpointDetailLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <AssetConsistencyPanel />
      {children}
    </>
  );
}
