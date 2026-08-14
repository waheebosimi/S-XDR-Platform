import { LiveEventsBridge } from "@/components/realtime/LiveEventsBridge";

export default function LocaleTemplate({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <>
      <LiveEventsBridge />
      {children}
    </>
  );
}
