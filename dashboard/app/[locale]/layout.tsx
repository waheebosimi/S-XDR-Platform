import { Shell } from "@/components/layout/Shell";

export default function LocaleLayout({
  children,
  params,
}: {
  children: React.ReactNode;
  params: { locale: string };
}) {
  const locale = params.locale === "en" ? "en" : "ar";

  return <Shell locale={locale}>{children}</Shell>;
}