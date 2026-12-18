import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badgeVariants = cva(
  'inline-flex items-center rounded px-2 py-0.5 text-xs font-semibold transition-colors',
  {
    variants: {
      variant: {
        default:  'bg-surface-700 text-gray-300',
        critical: 'bg-red-900/60 text-red-300 border border-red-700',
        high:     'bg-orange-900/60 text-orange-300 border border-orange-700',
        medium:   'bg-yellow-900/60 text-yellow-300 border border-yellow-700',
        low:      'bg-blue-900/60 text-blue-300 border border-blue-700',
        info:     'bg-surface-700 text-gray-400 border border-surface-600',
        running:  'bg-yellow-900/60 text-yellow-300 border border-yellow-600 animate-pulse-slow',
        success:  'bg-terminal-900/60 text-terminal-300 border border-terminal-700',
      },
    },
    defaultVariants: { variant: 'default' },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
