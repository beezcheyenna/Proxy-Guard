import { detect } from "tinyld";

const REPLIES = {
  en: {
    language: "English",
    heading: "AI triage",
  },
  zh: {
    language: "Simplified Chinese",
    heading: "AI 分析",
  },
  ja: {
    language: "Japanese",
    heading: "AI による分析",
  },
  ru: {
    language: "Russian",
    heading: "Анализ ИИ",
  },
  fa: {
    language: "Persian",
    heading: "تحلیل هوش مصنوعی",
  },
};
const FALLBACK_REPLY = { heading: "AI" };
const TEMPLATE_TITLE_PREFIX = /^\[(?:Bug|Feature|Compatibility|Docs)\]\s*/i;
const TEMPLATE_HEADING = /^ {0,3}###\s+.+ \/ /u;
const TEMPLATE_CHOICE = /^[\p{Script=Latin} ]+ \/ [\p{Script=Han} ]+$/u;
const MARKDOWN_FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/u;

function reporterProse(body) {
  const lines = body.replace(/<!--[\s\S]*?(?:-->|$)/gu, "").split(/\r?\n/u);
  const prose = [];
  let fence;
  for (const line of lines) {
    const match = line.match(MARKDOWN_FENCE);
    if (match) {
      const [, marker, suffix] = match;
      if (!fence) {
        fence = marker;
      } else if (marker[0] === fence[0] && marker.length >= fence.length && !suffix.trim()) {
        fence = undefined;
      }
      continue;
    }
    if (fence ||
        TEMPLATE_HEADING.test(line) || TEMPLATE_CHOICE.test(line.trim()) ||
        /^\s*(?:>|[-*+]\s+\[[ xX]\]\s)/u.test(line) ||
        /^_No response_$/iu.test(line.trim())) {
      continue;
    }
    prose.push(line);
  }
  return prose.join(" ");
}

export function issueReplyLanguage(issue) {
  const title = (issue.title ?? "").replace(TEMPLATE_TITLE_PREFIX, "");
  const sample = `${title} ${reporterProse(issue.body ?? "")}`
    .replace(/`+[^`\r\n]+`+/gu, " ")
    .replace(/!?\[([^\]\n]*)\]\([^)\n]*\)/gu, "$1")
    .replace(/https?:\/\/\S+/giu, " ")
    .trim()
    .slice(0, 4_000);
  return REPLIES[detect(sample)] ?? FALLBACK_REPLY;
}
