"use client";

import {
  Bubble,
  BubbleContent,
} from "@permdock/ui/components/bubble";
import { Button } from "@permdock/ui/components/button";
import {
  MessageContent as MessageBody,
  MessageFooter,
  Message as MessageRoot,
} from "@permdock/ui/components/message";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@permdock/ui/components/tooltip";
import { cn } from "@permdock/ui/lib/utils";
import { cjk } from "@streamdown/cjk";
import { code } from "@streamdown/code";
import { math } from "@streamdown/math";
import type { ComponentProps } from "react";
import { createContext, memo, useContext } from "react";
import type { UrlTransform } from "streamdown";
import { defaultUrlTransform, Streamdown } from "streamdown";

// Built on the shadcn/ui Message, Bubble and Tooltip components, following
// https://ui.shadcn.com/docs/ai-elements/base/message.md.

type MessageRole = "system" | "user" | "assistant";

const MessageRoleContext = createContext<MessageRole>("assistant");

export type MessageProps = ComponentProps<typeof MessageRoot> & {
  from: MessageRole;
};

export const Message = ({ from, ...props }: MessageProps) => (
  <MessageRoleContext value={from}>
    <MessageRoot align={from === "user" ? "end" : "start"} {...props} />
  </MessageRoleContext>
);

export type MessageContentProps = ComponentProps<typeof MessageBody>;

export const MessageContent = ({
  children,
  ...props
}: MessageContentProps) => {
  const from = useContext(MessageRoleContext);
  return (
    <MessageBody {...props}>
      {from === "user" ? (
        <Bubble align="end" variant="muted">
          <BubbleContent>{children}</BubbleContent>
        </Bubble>
      ) : (
        children
      )}
    </MessageBody>
  );
};

export type MessageActionsProps = ComponentProps<typeof MessageFooter>;

export const MessageActions = (props: MessageActionsProps) => (
  <MessageFooter {...props} />
);

export type MessageActionProps = ComponentProps<typeof Button> & {
  label: string;
};

export const MessageAction = ({ label, ...props }: MessageActionProps) => (
  <Tooltip>
    <TooltipTrigger
      render={
        <Button
          aria-label={label}
          size="icon-sm"
          type="button"
          variant="ghost"
          {...props}
        />
      }
    />
    <TooltipContent>
      <p>{label}</p>
    </TooltipContent>
  </Tooltip>
);

export type MessageResponseProps = ComponentProps<typeof Streamdown>;

const streamdownPlugins = { cjk, code, math };

const relativeUrlPattern = /^(?:\/(?!\/)|\.{1,2}\/|#)/u;

/**
 * Keeps image sources that are relative or on one of `allowedOrigins` and drops
 * every other remote image, so model output cannot load a tracking or
 * exfiltration URL without a click (vercel/streamdown#640). Other URLs go
 * through Streamdown's default transform.
 */
export function createImageUrlTransform(
  allowedOrigins: readonly string[]
): UrlTransform {
  const origins = new Set(allowedOrigins);
  return (url, key, node) => {
    if (node.tagName !== "img" || key !== "src") {
      return defaultUrlTransform(url, key, node);
    }
    if (relativeUrlPattern.test(url)) {
      return defaultUrlTransform(url, key, node);
    }
    if (!URL.canParse(url)) {
      return null;
    }
    return origins.has(new URL(url).origin)
      ? defaultUrlTransform(url, key, node)
      : null;
  };
}

export const blockRemoteImagesUrlTransform = createImageUrlTransform([]);

export const MessageResponse = memo(
  ({ className, ...props }: MessageResponseProps) => (
    <Streamdown
      className={cn(
        "size-full [&>*:first-child]:mt-0 [&>*:last-child]:mb-0",
        className
      )}
      plugins={streamdownPlugins}
      urlTransform={blockRemoteImagesUrlTransform}
      {...props}
    />
  ),
  (prevProps, nextProps) =>
    prevProps.children === nextProps.children &&
    nextProps.isAnimating === prevProps.isAnimating &&
    nextProps.urlTransform === prevProps.urlTransform
);

MessageResponse.displayName = "MessageResponse";
