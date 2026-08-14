import { WatchlistCenter } from "@/components/watchlist/WatchlistCenter";

export default function WatchlistPage({ params }: { params: { locale: string } }) {
  return <WatchlistCenter locale={params.locale === "en" ? "en" : "ar"} />;
}
