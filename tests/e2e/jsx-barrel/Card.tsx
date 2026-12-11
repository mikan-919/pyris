import { Tag } from "./Tag";

export const BarrelCard = ({ title, tag }: { title: string; tag: string }) => {
  const prefix = `[${title}]`;
  return (
    <article class="barrel-card">
      <h4>{prefix}</h4>
      <Tag label={tag} />
    </article>
  );
};

export const AsyncProfile = async ({ name }: { name: string }) => {
  const upper = await Promise.resolve(name.toUpperCase());
  return <div class="async-profile">User: {upper}</div>;
};
