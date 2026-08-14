import ar from "./messages/ar.json";
import en from "./messages/en.json";

export type Locale = "ar" | "en";
export const locales: Locale[] = ["ar", "en"];

type Dict = Record<string, any>;
const dicts: Record<Locale, Dict> = { ar, en };

export function getDict(locale: string): Dict {
  return dicts[(locale === "en" ? "en" : "ar") as Locale];
}

export function t(dict: Dict, key: string): string {
  const parts = key.split(".");
  let cur: any = dict;
  for (const p of parts) cur = cur?.[p];
  return typeof cur === "string" ? cur : key;
}
