import IdentityReviewCenter from "../../../components/identity/IdentityReviewCenter";

export const dynamic = "force-dynamic";

type PageProps = {
  params: {
    locale: string;
  };
};

export default function IdentityPage({ params }: PageProps) {
  return <IdentityReviewCenter locale={params.locale || "ar"} />;
}
