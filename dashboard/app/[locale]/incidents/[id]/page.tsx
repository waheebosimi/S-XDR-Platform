import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";
export const revalidate = 0;

export default function Page({ params }: { params: { locale: string; id: string } }) {
  redirect(`/${params.locale}/cases/${params.id}`);
}
