import "@fontsource-variable/plus-jakarta-sans";
import "@fontsource-variable/inter";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "../../frontend/src/styles/vars.css";
import "../../frontend/src/styles/model.css";
import "./globals.css";
import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { Footer, Header } from "@/components/frame";

export const metadata: Metadata = {
  title: { default: "CloudShield: one clear picture of your cloud", template: "%s | CloudShield" },
  description: "CloudShield builds a model of your AWS, Azure and Google Cloud accounts and shows the ways from the internet to your data. Find out which fix closes the most of them.",
};
export const viewport: Viewport = { width: "device-width", initialScale: 1, themeColor: "#F4F8FC", colorScheme: "light" };

export default function Layout({ children }: { children: ReactNode }) {
  return <html lang="en"><body><Header /><main id="main">{children}</main><Footer /></body></html>;
}
