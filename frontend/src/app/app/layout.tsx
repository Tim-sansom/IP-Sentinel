import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { Providers } from "./providers";
import { Toaster } from "sonner";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "IP Sentinel",
  description: "Live threat monitoring dashboard",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className={`${geistSans.variable} ${geistMono.variable} antialiased`}>
        <Providers>
          {children}
        <Toaster 
  position="top-right"
  toastOptions={{
    classNames: {
      toast: '!bg-slate-900 !border-slate-700 !text-white dark:!bg-white dark:!border-slate-300 dark:!text-slate-900',
      title: '!text-white dark:!text-slate-900 font-semibold',
      description: '!text-blue-400 dark:!text-blue-600',
    },
  }}
/>
        </Providers>
      </body>
    </html>
  );
}
