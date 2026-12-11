export const Tag = ({ label }: { label: string }) => {
  const normalized = label.toUpperCase();
  return <span class="tag">{normalized}</span>;
};
