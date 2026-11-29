import "./globals.css";
import Splash from "@/components/Splash";

export const metadata = {
  title: "Cipher Eclipse",
  description: "Passive attack surface mapping and exploit-aware risk prioritisation",
};

export const viewport = {
  themeColor: "#050608",
};

export default function RootLayout({ children }) {
  return (
    // "ce-intro" hides the header logo until the intro emblem has landed in its place;
    // the intro removes the class, so the attribute changes after hydration on purpose.
    <html lang="en" className="dark ce-intro" suppressHydrationWarning>
      <head>
        <link rel="preload" href="/fonts/cinzel-latin.woff2" as="font" type="font/woff2" crossOrigin="anonymous" />
        <link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossOrigin="anonymous" />
      </head>
      <body>
        <Splash />
        {children}
      </body>
    </html>
  );
}
