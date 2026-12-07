import type { ReviewStatus } from '../../threat-model/types'

export function ReviewBadge({ review }: { review: ReviewStatus }) {
  if (review.state === 'reviewed') return null
  if (review.state === 'disputed')
    return (
      <span className="review-badge review-disputed" title={review.note}>
        Disputed
      </span>
    )
  return <span className="review-badge">Unreviewed</span>
}
