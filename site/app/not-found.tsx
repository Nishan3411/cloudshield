import Link from "next/link";
export default function NotFound() {
  return <article className="page"><header><h1>No way leads here.</h1><p className="lede">This address is not on the plan. <Link href="/">Go to the start</Link></p></header></article>;
}
