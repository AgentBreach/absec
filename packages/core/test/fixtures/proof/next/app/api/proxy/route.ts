import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get("url");
  const upstream = await fetch(target!);
  return new NextResponse(upstream.body);
}

export async function POST(request: NextRequest) {
  const { returnTo } = await request.json();
  return NextResponse.redirect(new URL(returnTo, request.url));
}
