"use client";

import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@permdock/ui/components/empty";
import {
  MessageScroller,
  MessageScrollerButton,
  MessageScrollerContent,
  MessageScrollerProvider,
  MessageScrollerViewport,
} from "@permdock/ui/components/message-scroller";
import { cn } from "@permdock/ui/lib/utils";
import type { ComponentProps, ReactNode } from "react";

// Built on the shadcn/ui Message Scroller, following the Chat pattern at
// https://ui.shadcn.com/docs/ai-elements/base/chat.md. Wrap each message in a
// `MessageScrollerItem` with its `messageId`, and set `scrollAnchor` on the
// person's messages. The primitive renders the `log` role and the labelled
// scroll region itself.

export type ConversationProps = ComponentProps<typeof MessageScroller>;

export const Conversation = ({ className, ...props }: ConversationProps) => (
  <MessageScrollerProvider autoScroll>
    <MessageScroller className={cn("flex-1", className)} {...props} />
  </MessageScrollerProvider>
);

export type ConversationContentProps = ComponentProps<
  typeof MessageScrollerContent
>;

export const ConversationContent = ({
  className,
  ...props
}: ConversationContentProps) => (
  <MessageScrollerViewport>
    <MessageScrollerContent className={cn("p-4", className)} {...props} />
  </MessageScrollerViewport>
);

export type ConversationEmptyStateProps = ComponentProps<typeof Empty> & {
  title?: string;
  description?: string;
  icon?: ReactNode;
};

export const ConversationEmptyState = ({
  className,
  title = "No messages yet",
  description = "Start a conversation to see messages here",
  icon,
  children,
  ...props
}: ConversationEmptyStateProps) => (
  <Empty className={cn("h-full", className)} {...props}>
    {children ?? (
      <EmptyHeader>
        {icon ? <EmptyMedia variant="icon">{icon}</EmptyMedia> : null}
        <EmptyTitle>{title}</EmptyTitle>
        {description ? (
          <EmptyDescription>{description}</EmptyDescription>
        ) : null}
      </EmptyHeader>
    )}
  </Empty>
);

export type ConversationScrollButtonProps = ComponentProps<
  typeof MessageScrollerButton
>;

export const ConversationScrollButton = (
  props: ConversationScrollButtonProps
) => <MessageScrollerButton {...props} />;
