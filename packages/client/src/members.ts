export function shownMember(member: string): string {
  return member.startsWith('token:') ? `service:${member.slice('token:'.length)}` : member;
}

export function apiMember(member: string): string {
  return member.startsWith('service:') ? `token:${member.slice('service:'.length)}` : member;
}

export function serviceName(member: string): string {
  return member.replace(/^(?:service|token):/, '');
}
